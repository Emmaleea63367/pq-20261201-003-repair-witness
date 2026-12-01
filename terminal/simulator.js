import { DatabaseSync } from 'node:sqlite';
import { lstatSync,mkdirSync,readFileSync,writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonical,code,digest,ensure,integer,parseJSON,required,shape,uniqueCodes,within } from '../core/input.js';
import { derivedPublic,checkStamp,checksum,keypair,publicKey,stamp } from '../core/proof.js';
import { observationDomain } from './evidence.js';
import { fieldVerificationDomain } from '../assurance/field-verification.js';
import { checkPermit } from '../dispatch/permit.js';
import { journalPage } from './activity.js';
import { documentFor } from '../dispatch/terminal-document.js';
import { receiptDomain } from '../dispatch/receipts.js';

function privatePath(path,type) {
  const info=lstatSync(path);
  const good=type==='directory'?info.isDirectory():info.isFile();
  ensure(good&&(info.mode&0o077)===0,'STORAGE','模拟站文件缺失、权限或类型不合法');
}

const stateFile='terminal.sqlite';
const identityFile='terminal-private.json';
const schema=`
CREATE TABLE observations (
  counter INTEGER PRIMARY KEY,
  boot TEXT NOT NULL,
  sensed_at INTEGER NOT NULL,
  signed TEXT NOT NULL
) STRICT;
CREATE TABLE admissions (
  id TEXT PRIMARY KEY,
  isolation TEXT NOT NULL,
  counter INTEGER NOT NULL,
  boot TEXT NOT NULL,
  profile TEXT NOT NULL,
  revision INTEGER NOT NULL,
  observation TEXT NOT NULL,
  valid_until INTEGER NOT NULL,
  accepted_at INTEGER NOT NULL,
  digest TEXT NOT NULL,
  signed TEXT NOT NULL
) STRICT;
CREATE TABLE effects (
  reservation TEXT PRIMARY KEY,
  work TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK(outcome IN ('produced','unused')),
  result TEXT NOT NULL
) STRICT;
CREATE UNIQUE INDEX work_once ON effects(work) WHERE outcome='produced';
`;

export class Terminal {
  #db;

  static create(root,input) {
    shape(input,['station','desk','public']);
    const station=code(input.station,'站点');
    const desk=code(input.desk,'调度台');
    const trusted=publicKey(input.public);
    const kp=keypair();
    mkdirSync(root,{mode:0o700});
    writeFileSync(join(root,identityFile),canonical({station,desk,trusted,key:kp.secret,public:kp.public}),
      {flag:'wx',mode:0o600});
    const dbPath=join(root,stateFile);
    writeFileSync(dbPath,'',{flag:'wx',mode:0o600});
    const db=new DatabaseSync(dbPath);
    try {
      db.exec(schema);
    } finally {
      db.close();
    }
    return {station,public:kp.public,desk};
  }

  constructor(root) {
    privatePath(root,'directory');
    privatePath(join(root,identityFile),'file');
    privatePath(join(root,stateFile),'file');
    this.identity=parseJSON(readFileSync(join(root,identityFile),'utf8'),4096);
    const {station,desk,key,public: own,trusted}=this.identity;
    code(station);
    code(desk);
    publicKey(trusted);
    ensure(own===derivedPublic(key),'KEY','终端密钥与身份不一致');
    this.#db=new DatabaseSync(join(root,stateFile));
    this.#db.exec('PRAGMA busy_timeout=6000; PRAGMA journal_mode=WAL');
  }

  close() {
    this.#db.close();
  }

  #transaction(fn) {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const result=fn();
      this.#db.exec('COMMIT');
      return result;
    } catch(error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  #latest() {
    return this.#db.prepare('SELECT * FROM observations ORDER BY counter DESC LIMIT 1').get();
  }

  observe(at,input) {
    integer(at,'观测时刻');
    shape(input,['boot','image','features']);
    const boot=code(input.boot,'启动代');
    const image=digest(input.image,'镜像摘要');
    const features=uniqueCodes(input.features,'安全开关').sort();
    return this.#transaction(()=>{
      const previous=this.#latest();
      ensure(!previous||at>=previous.sensed_at,'TIME','模拟终端时间不可回退');
      if (previous&&previous.boot!==boot) {
        const old=this.#db.prepare('SELECT counter FROM observations WHERE boot=?').get(boot);
        ensure(!old,'STALE','模拟终端不能复用旧启动代');
      }
      const counter=(previous?.counter??0)+1;
      const body={station:this.identity.station,counter,boot,image,features,sensedAt:at};
      const signed=stamp(observationDomain,body,this.identity.key);
      this.#db.prepare('INSERT INTO observations VALUES(?,?,?,?)').run(counter,boot,at,canonical(signed));
      return signed;
    });
  }

  history(input={}) {
    return journalPage(this.#db,this.identity,input);
  }

  #checkAdmission(signed,at) {
    shape(signed,['payload','signature']);
    const p=checkStamp(fieldVerificationDomain,signed,this.identity.trusted);
    shape(p,['desk','id','isolation','station','zone','counter','boot','image','features',
      'profile','revision','observation','inspector','organization','issued','validUntil']);
    ensure(p.desk===this.identity.desk&&p.station===this.identity.station,'DENIED','准入属于另一调度台或终端');
    code(p.id,'现场核验号');code(p.isolation,'隔离单');code(p.boot,'启动代');code(p.profile,'配置');
    integer(p.counter,'核验序号',1);
    integer(p.revision,'配置版次',1);
    digest(p.image,'镜像摘要');digest(p.observation,'观测摘要');
    uniqueCodes(p.features,'核验安全开关');
    integer(p.issued,'核验时刻',1);
    integer(p.validUntil,'核验适用截止',p.issued+1);
    integer(at,'终端时间');
    const source=this.#db.prepare('SELECT * FROM observations WHERE counter=?').get(p.counter);
    ensure(source,'STALE','终端没有核验所指向的本地观测，准入不能替另一台终端作证');
    ensure(source.boot===p.boot,'TRUST','核验启动代与本机观测不符');
    const signedObservation=JSON.parse(source.signed);
    const observed=signedObservation.payload;
    ensure(observed.image===p.image&&checksum(signedObservation)===p.observation,
      'INTEGRITY','核验配置与本机当时核过的观测不符');
    ensure(canonical(observed.features)===canonical([...p.features].sort()),
      'INTEGRITY','核验安全开关与本机观测不符');
    ensure(at<=p.validUntil,'TRUST','现场核验适用期已过，需要新的独立核验');
    const latest=this.#latest();
    ensure(latest&&latest.boot===p.boot,'TRUST','终端已经重启，旧现场核验不适用于当前启动代');
    return {p,source,hash:checksum(signed)};
  }

  acceptAdmission(signed,at) {
    integer(at,'终端时间');
    return this.#transaction(()=>{
      const {p,hash}=this.#checkAdmission(signed,at);
      const prior=this.#db.prepare('SELECT signed FROM admissions WHERE id=?').get(p.id);
      if (prior) {
        ensure(checksum(JSON.parse(prior.signed))===hash,'CONFLICT','核验号已绑定另一份准入来件');
        return {id:p.id,replay:true};
      }
      ensure(!this.#db.prepare('SELECT 1 FROM admissions WHERE counter=?').get(p.counter),
        'CONFLICT','该观测已有另一份现场核验准入');
      this.#db.prepare('INSERT INTO admissions VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(
        p.id,p.isolation,p.counter,p.boot,p.profile,p.revision,p.observation,p.validUntil,at,hash,canonical(signed),
      );
      return {id:p.id,isolation:p.isolation,counter:p.counter,boot:p.boot,validUntil:p.validUntil,replay:false};
    });
  }

  admissions(input={}) {
    shape(input,[],['after','limit']);
    const after=input.after===undefined?'':code(input.after,'游标');
    const limit=integer(input.limit??25,'数量',1,100);
    const rows=this.#db.prepare('SELECT * FROM admissions WHERE id>? ORDER BY id LIMIT ?').all(after,limit+1);
    const items=rows.slice(0,limit).map(row=>({
      id:row.id,isolation:row.isolation,counter:row.counter,boot:row.boot,profile:row.profile,
      revision:row.revision,observation:row.observation,validUntil:row.valid_until,
      acceptedAt:row.accepted_at,digest:row.digest,
    }));
    return {station:this.identity.station,items,next:rows.length>limit?items.at(-1).id:null};
  }

  // 终端自行识别许可使用的准入与自身当前状态是否一致。
  #requireApplicableAdmission(permit,at) {
    ensure(permit.admission,'TRUST','恢复期许可缺少现场核验准入，终端拒绝执行');
    const admission=required(
      this.#db.prepare('SELECT * FROM admissions WHERE id=?').get(permit.admission),
      '许可指向的现场核验准入',
    );
    ensure(admission.digest===permit.admissionDigest,'INTEGRITY','许可的准入摘要与终端受理记录不符');
    ensure(at<=admission.valid_until,'TRUST','现场核验适用期已过，须等待新的独立核验');
    const last=required(this.#latest(),'终端观测');
    ensure(last.boot===admission.boot,'TRUST','终端已经重启，许可依据的现场核验不再适用');
    const source=required(
      this.#db.prepare('SELECT signed FROM observations WHERE counter=?').get(admission.counter),
      '准入对应的本地观测',
    );
    const signedObservation=JSON.parse(source.signed);
    const observed=signedObservation.payload;
    ensure(checksum(signedObservation)===admission.observation,'INTEGRITY','准入观测与本机事实不符');
    const recent=JSON.parse(last.signed).payload;
    ensure(recent.image===observed.image&&
      canonical(recent.features)===canonical(observed.features),
      'TRUST','终端配置已改变，许可依据的现场核验不再适用');
    return admission;
  }

  result(id) {
    const row=this.#db.prepare('SELECT result FROM effects WHERE reservation=?').get(code(id,'预约'));
    return row?JSON.parse(row.result):null;
  }

  process(signed,at,{unused=false}={}) {
    const permit=checkPermit(this.identity.trusted,signed);
    ensure(permit.desk===this.identity.desk&&permit.station===this.identity.station,'DENIED','许可属于另一调度台或终端');
    integer(at,'终端时间');
    return this.#transaction(()=>{
      const previous=this.result(permit.reservation);
      if (previous) {
        ensure(previous.receipt.payload.permit===checksum(signed),'CONFLICT','原办理使用另一许可');
        return previous;
      }
      const last=required(this.#latest(),'终端观测');
      if (!unused) {
        ensure(within(at,permit.issued,permit.expires),'TIME','许可不可执行');
        const old=this.#db.prepare('SELECT signed FROM observations WHERE counter=?').get(permit.counter);
        const observation=old?JSON.parse(old.signed):null;
        const recent=JSON.parse(last.signed).payload;
        ensure(observation&&checksum(observation)===permit.observation&&recent.boot===permit.boot&&
          recent.image===observation.payload.image&&canonical(recent.features)===canonical(observation.payload.features),
          'TRUST','终端当前环境与许可不一致');
        if (permit.admission) this.#requireApplicableAdmission(permit,at);
        ensure(!this.#db.prepare("SELECT 1 FROM effects WHERE work=? AND outcome='produced'").get(permit.work),
          'CONFLICT','工单已在本终端生成凭单');
      }
      ensure(at>=last.sensed_at&&at>=permit.issued,'TIME','执行时点早于当前事实');
      const document=unused?null:documentFor(permit,at);
      const body={
        station:permit.station,reservation:permit.reservation,permit:checksum(signed),
        boot:last.boot,counter:last.counter,occurredAt:at,
        outcome:unused?'unused':'produced',document:document?checksum(document):null,
      };
      const result={receipt:stamp(receiptDomain,body,this.identity.key),document};
      this.#db.prepare('INSERT INTO effects VALUES(?,?,?,?)').run(permit.reservation,permit.work,
        body.outcome,canonical(result));
      return result;
    });
  }
}
