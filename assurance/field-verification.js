import {
  canonical,code,digest,ensure,integer,required,shape,smallText,uniqueCodes,
} from '../core/input.js';
import { checkStamp,checksum,stamp } from '../core/proof.js';
import { requireZone } from '../core/roles.js';
import { event } from './journal.js';
import {
  activeProfile,featureMatch,getStation,
} from '../terminal/profiles.js';

export const fieldVerificationDomain='reserve-desk/field-verification/v1';

export function latestIsolation(store,station,{openOnly=false}={}) {
  const row=openOnly
    ? store.get('SELECT * FROM isolations WHERE station=? AND cleared_at IS NULL ORDER BY opened_at DESC,id DESC LIMIT 1',station)
    : store.get('SELECT * FROM isolations WHERE station=? ORDER BY opened_at DESC,id DESC LIMIT 1',station);
  return row??null;
}

export function stationUnderAdmission(store,station) {
  return store.get('SELECT 1 FROM isolations WHERE station=? LIMIT 1',station)!==undefined;
}

export function recordMaintenanceNote(store,actor,at,input) {
  shape(input,['id','isolation','summary']);
  const id=code(input.id,'维修说明号');
  const isolation=required(store.get('SELECT * FROM isolations WHERE id=?',code(input.isolation,'隔离单')),'隔离单');
  const station=getStation(store,isolation.station);
  requireZone(actor,station.zone);
  ensure(actor.role==='maintainer','DENIED','维修说明须由维修角色登记');
  ensure(isolation.cleared_at===null,'STATE','隔离已解除，不能补登记维修说明');
  ensure(!store.get('SELECT 1 FROM maintenance_notes WHERE id=?',id),'CONFLICT','维修说明号已经使用');
  const summary=smallText(input.summary,'维修说明');
  store.change('INSERT INTO maintenance_notes VALUES(?,?,?,?,?,?,?)',
    id,isolation.id,station.id,actor.id,actor.organization,summary,at);
  event(store,actor,at,'maintenance-note',id,{isolation:isolation.id,station:station.id,organization:actor.organization});
  return {id,isolation:isolation.id,station:station.id,maintainer:actor.id,organization:actor.organization,recordedAt:at};
}

function maintenanceParties(store,isolation) {
  return store.all('SELECT DISTINCT organization FROM maintenance_notes WHERE isolation=?',isolation.id)
    .map(row=>row.organization);
}

function verifyVerificationPayload(payload,publicKey) {
  shape(payload,['payload','signature']);
  const body=checkStamp(fieldVerificationDomain,payload,publicKey);
  shape(body,['desk','id','isolation','station','zone','counter','boot','image','features',
    'profile','revision','observation','inspector','organization','issued','validUntil']);
  for (const key of ['desk','id','isolation','station','zone','boot','profile','inspector','organization']) {
    code(body[key],key);
  }
  integer(body.counter,'核验序号',1);
  integer(body.revision,'配置版次',1);
  digest(body.image,'镜像摘要');
  digest(body.observation,'观测摘要');
  uniqueCodes(body.features,'核验安全开关');
  integer(body.issued,'核验时刻',1);
  integer(body.validUntil,'核验适用截止',body.issued+1);
  return body;
}

export function issueFieldVerification(store,actor,at,input) {
  shape(input,['id','isolation','counter','validFor']);
  const id=code(input.id,'现场核验号');
  const isolation=required(store.get('SELECT * FROM isolations WHERE id=?',code(input.isolation,'隔离单')),'隔离单');
  const station=getStation(store,isolation.station);
  requireZone(actor,station.zone);
  ensure(actor.role==='inspector','DENIED','现场核验须由库区检查角色签发');
  ensure(isolation.cleared_at===null,'STATE','隔离已解除，核验单应针对新的隔离事件');
  const counter=integer(input.counter,'现场核验序号',1);
  const validFor=integer(input.validFor,'核验适用期',1,86400);
  ensure(!store.get('SELECT 1 FROM field_verifications WHERE id=?',id),'CONFLICT','现场核验号已经使用');
  const parties=maintenanceParties(store,isolation);
  ensure(parties.length>0,'STATE','隔离事件缺少维修说明，无法安排独立现场核验');
  ensure(!parties.includes(actor.organization),'DENIED','现场核验人须独立于提交维修说明的组织');
  const observation=required(
    store.get('SELECT * FROM observations WHERE station=? AND counter=?',station.id,counter),
    '现场核验所依据的终端观测',
  );
  ensure(counter>isolation.marker,'STALE','核验对象必须是本次隔离之后的终端观测');
  ensure(observation.sensed_at>=isolation.opened_at&&observation.sensed_at<=at,'TIME','核验观测不在本次隔离区间内');
  // 该观测若已被前一次隔离的核验使用，不能在新隔离里再次作证。
  const reused=store.get(
    'SELECT v.id FROM field_verifications AS v WHERE v.station=? AND v.counter=? AND v.isolation<>?',
    station.id,counter,isolation.id,
  );
  ensure(!reused,'STALE','该观测已用于早先隔离的现场核验，不能替新隔离作证');
  const profile=activeProfile(store,station.profile,at);
  ensure(observation.sensed_at>=profile.not_before&&at-observation.sensed_at<profile.max_age,
    'TRUST','核验观测已超出配置取证时效');
  ensure(observation.image===profile.image&&featureMatch(observation,profile),'TRUST','核验观测与当前生效配置不符');
  ensure(!store.get('SELECT 1 FROM field_verifications WHERE station=? AND counter=?',station.id,counter),
    'CONFLICT','该观测已被另一份现场核验使用，不能替作新核验');
  const validUntil=at+validFor;
  const payload={
    desk:store.identity.name,
    id,
    isolation:isolation.id,
    station:station.id,
    zone:station.zone,
    counter,
    boot:observation.boot,
    image:observation.image,
    features:JSON.parse(observation.features),
    profile:profile.id,
    revision:profile.revision,
    observation:observation.digest,
    inspector:actor.id,
    organization:actor.organization,
    issued:at,
    validUntil,
  };
  const signed=stamp(fieldVerificationDomain,payload,store.keys.signing);
  const hash=checksum(signed);
  store.change(
    `INSERT INTO field_verifications(id,isolation,station,counter,boot,image,features,profile,profile_revision,
      observation_digest,valid_until,issued_at,inspector,organization,digest,signed)
     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    id,isolation.id,station.id,counter,observation.boot,observation.image,observation.features,
    profile.id,profile.revision,observation.digest,validUntil,at,actor.id,actor.organization,hash,canonical(signed),
  );
  event(store,actor,at,'field-verification',id,{
    isolation:isolation.id,station:station.id,counter,boot:observation.boot,
    profile:profile.id,revision:profile.revision,validUntil,
  });
  return signed;
}

export function getVerification(store,id) {
  return required(store.get('SELECT * FROM field_verifications WHERE id=?',code(id,'现场核验')),'现场核验单');
}

export function verifyFieldVerification(store,signed) {
  shape(signed,['payload','signature']);
  const body=verifyVerificationPayload(signed,store.identity.public);
  const stored=getVerification(store,body.id);
  ensure(stored.digest===checksum(signed),'INTEGRITY','核验单签名与登记不符');
  ensure(stored.station===body.station&&stored.counter===body.counter&&stored.boot===body.boot&&
    stored.observation_digest===body.observation&&stored.isolation===body.isolation,
  'INTEGRITY','核验单索引与正文不符');
  return {body,stored};
}

// 判定某站点当前是否存在仍适用的现场核验准入。
// 准入只在“同一启动代 + 同一配置 + 适用期内”有效；重启、改配置、过期都需要新的独立核验。
export function admissionFor(store,station,at,trust) {
  const profile=trust.profile;
  const observation=trust.observation;
  const reasons=[];
  if (!stationUnderAdmission(store,station.id)) return {required:false,verification:null,reasons};
  const row=store.get(
    'SELECT * FROM field_verifications WHERE station=? ORDER BY issued_at DESC,id DESC LIMIT 1',
    station.id,
  );
  if (!row) {
    reasons.push('requires-field-verification');
    return {required:true,verification:null,reasons};
  }
  if (at>row.valid_until) reasons.push('field-verification-expired');
  if (!observation) reasons.push('no-signed-observation');
  if (observation&&observation.boot!==row.boot) reasons.push('boot-changed-since-verification');
  if (observation&&observation.counter!==row.counter&&
      (observation.boot!==row.boot||observation.image!==row.image||
        canonical(JSON.parse(observation.features).sort())!==canonical(JSON.parse(row.features).sort()))) {
    reasons.push('terminal-state-changed-since-verification');
  }
  if (profile.revision!==row.profile_revision||profile.image!==row.image) {
    reasons.push('profile-changed-since-verification');
  }
  if (observation&&observation.counter<row.counter) reasons.push('observation-rolled-back');
  const applicable=reasons.length===0;
  return {
    required:true,
    verification:applicable?{
      id:row.id,isolation:row.isolation,counter:row.counter,boot:row.boot,
      profile:row.profile,revision:row.profile_revision,observation:row.observation_digest,
      issuedAt:row.issued_at,validUntil:row.valid_until,inspector:row.inspector,
      organization:row.organization,digest:row.digest,
    }:null,
    reasons,
    latest:row.id,
  };
}

export function verificationPage(store,actor,_at,input) {
  shape(input,['zone'],['after','limit']);
  const zone=code(input.zone,'库区');
  requireZone(actor,zone);
  const after=input.after===undefined?'':code(input.after,'游标');
  const limit=integer(input.limit??25,'数量',1,100);
  const rows=store.all(`
    SELECT v.* FROM field_verifications AS v JOIN stations AS s ON s.id=v.station
    WHERE s.zone=? AND v.id>? ORDER BY v.id LIMIT ?
  `,zone,after,limit+1);
  const items=rows.slice(0,limit).map(row=>({
    id:row.id,isolation:row.isolation,station:row.station,counter:row.counter,boot:row.boot,
    profile:row.profile,revision:row.profile_revision,observation:row.observation_digest,
    issuedAt:row.issued_at,validUntil:row.valid_until,inspector:row.inspector,
    organization:row.organization,digest:row.digest,
  }));
  return {items,next:rows.length>limit?rows[limit-1].id:null};
}
