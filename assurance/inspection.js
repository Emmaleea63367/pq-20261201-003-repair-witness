import { canonical, code, ensure, integer, required, shape } from '../core/input.js';
import { checkStamp, checksum } from '../core/proof.js';
import { requireZone } from '../core/roles.js';
import { getStation, latestObservation, publicTrust, stationTrust } from '../terminal/profiles.js';
import { verifyObservation } from '../terminal/evidence.js';
import { reservation, occupied } from '../dispatch/reservations.js';
import { checkPermit } from '../dispatch/permit.js';
import { verifyReceipt } from '../dispatch/receipts.js';
import { fieldVerificationDomain } from './field-verification.js';
import { verifyJournal } from './journal.js';

export function stationReport(store,person,at,input) {
  shape(input,['station']);
  const station=getStation(store,input.station);
  requireZone(person,station.zone);
  const trust=stationTrust(store,station,at);
  const used=occupied(store,station.id,at);
  const incidents=store.all(
    'SELECT id,reason,marker,opened_at,cleared_at,cleared_counter FROM isolations WHERE station=? ORDER BY opened_at DESC,id LIMIT 25',
    station.id,
  );
  return {...publicTrust(station,trust),allocated:used,remaining:station.capacity-used,incidents};
}

export function cases(store,person,at,input) {
  shape(input,['zone'],['after','limit']);
  const zone=code(input.zone,'库区');
  requireZone(person,zone);
  const after=input.after===undefined?'':code(input.after,'游标');
  const limit=integer(input.limit??25,'数量',1,100);
  const rows=store.all(
    `SELECT r.id,r.order_id,r.station,r.units,r.expires,r.state,r.reason,t.outcome,t.occurred_at,t.reviewed_at
      FROM reservations AS r JOIN orders AS o ON o.id=r.order_id
      LEFT JOIN receipts AS t ON t.reservation=r.id WHERE o.zone=? AND r.id>? AND
        (r.state IN ('review','observed') OR (r.state='dispatched' AND r.expires<=?))
      ORDER BY r.id LIMIT ?`,zone,after,at,limit+1,
  );
  const items=rows.slice(0,limit).map(row=>({
    ...row,
    nextAction:row.outcome===null?'request-terminal-result':row.outcome==='unused'?'review-unused':'review-produced',
  }));
  return {items,next:rows.length>limit?items.at(-1).id:null};
}

export function traceReservation(store,person,at,input) {
  shape(input,['reservation']);
  const row=reservation(store,input.reservation);
  const station=getStation(store,row.station);
  requireZone(person,station.zone);
  const permit=store.get(
    'SELECT digest,issued_at,revoked_at,revocation_reason,signed FROM permits WHERE reservation=?',row.id,
  );
  const receipt=store.get(
    'SELECT station_counter,outcome,digest,occurred_at,received_at,reviewed_at,review_reason FROM receipts WHERE reservation=?',
    row.id,
  );
  const current=latestObservation(store,station.id);
  const trust=stationTrust(store,station,at);
  const permitBody=permit?checkPermit(store.identity.public,JSON.parse(permit.signed)):null;
  return {
    reservation:row,
    permit:permit?{
      digest:permit.digest,issued_at:permit.issued_at,revoked_at:permit.revoked_at,
      revocation_reason:permit.revocation_reason,
      admission:permitBody.admission,admissionDigest:permitBody.admissionDigest,
    }:null,
    receipt:receipt??null,
    currentCounter:current?.counter??null,
    admissionRequired:trust.admission.required,
    currentAdmission:trust.admission.verification?{
      id:trust.admission.verification.id,counter:trust.admission.verification.counter,
      boot:trust.admission.verification.boot,validUntil:trust.admission.verification.validUntil,
    }:null,
  };
}

function observationCheck(store,row) {
  const station=getStation(store,row.station);
  const signed=JSON.parse(row.signed);
  const evidence=verifyObservation(station.public,signed);
  ensure(evidence.station===station.id&&evidence.counter===row.counter&&evidence.boot===row.boot&&
    evidence.image===row.image&&evidence.sensedAt===row.sensed_at&&row.received_at>=row.sensed_at&&
    canonical(evidence.features)===row.features&&row.digest===checksum(signed),
  'INTEGRITY','观测索引与签名事实不符');
}

function fieldVerificationCheck(store,row) {
  const station=getStation(store,row.station);
  const signed=JSON.parse(row.signed);
  const body=checkStamp(fieldVerificationDomain,signed,store.identity.public);
  const observation=required(
    store.get('SELECT digest,boot,image,features FROM observations WHERE station=? AND counter=?',
      row.station,row.counter),
    '核验绑定的观测',
  );
  ensure(body.id===row.id&&body.station===row.station&&body.isolation===row.isolation&&
    body.counter===row.counter&&body.boot===row.boot&&body.observation===row.observation_digest&&
    row.observation_digest===observation.digest&&body.boot===observation.boot&&
    body.image===observation.image&&row.digest===checksum(signed)&&
    canonical([...body.features].sort())===row.features,
  'INTEGRITY','现场核验单与观测或索引不符');
  const isolation=required(store.get('SELECT * FROM isolations WHERE id=?',row.isolation),'核验绑定的隔离单');
  ensure(isolation.station===row.station&&body.counter>isolation.marker&&
    body.issued>=isolation.opened_at,'INTEGRITY','现场核验不属于本次隔离后的新事实');
  const parties=store.all('SELECT organization FROM maintenance_notes WHERE isolation=?',row.isolation)
    .map(entry=>entry.organization);
  ensure(parties.length>0&&!parties.includes(body.organization),'INTEGRITY','核验组织未独立于维修组织');
  const inspector=required(store.get('SELECT * FROM operators WHERE id=?',body.inspector),'核验人');
  ensure(inspector.role==='inspector'&&inspector.organization===body.organization&&
    (inspector.zone===null||inspector.zone===station.zone),'INTEGRITY','核验人资格不符');
}

function reservationCheck(store,row) {
  const permit=store.get('SELECT * FROM permits WHERE reservation=?',row.id);
  const receipt=store.get('SELECT * FROM receipts WHERE reservation=?',row.id);
  if (!permit) {
    ensure(!receipt&&['held','released'].includes(row.state),'INTEGRITY','状态缺少许可或后置回执');
    return;
  }
  const signed=JSON.parse(permit.signed);
  const p=checkPermit(store.identity.public,signed);
  const source=required(store.get('SELECT * FROM observations WHERE station=? AND counter=?',row.station,row.counter),'原始证据');
  const work=required(store.get('SELECT * FROM orders WHERE id=?',row.order_id),'工单');
  ensure(permit.digest===checksum(signed)&&p.issued===permit.issued_at&&p.reservation===row.id&&
    p.work===row.order_id&&p.station===row.station&&p.counter===row.counter&&p.profile===row.profile&&
    p.revision===row.profile_revision&&p.observation===source.digest&&p.quantity===work.quantity&&p.quantity===row.units&&
    p.product===work.product&&p.zone===work.zone&&p.purpose===work.purpose,
  'INTEGRITY','许可未对应原始工单和站点证据');
  if (p.admission) {
    const verification=required(
      store.get('SELECT * FROM field_verifications WHERE id=?',p.admission),'许可绑定的现场核验');
    // 同一启动代下普通观测刷新会产生更大序号的新观测，许可绑定刷新后的观测、准入仍指向核验时观测，
    // 因此这里只核验“签发时”启动代与配置相容、摘要索引正确；当前适用性由 permit-status/stationTrust 负责。
    ensure(verification.station===row.station&&verification.digest===p.admissionDigest&&
      verification.boot===p.boot&&verification.profile_revision===p.revision,
    'INTEGRITY','许可绑定的现场核验与终端证据不符');
  } else {
    // 隔离开始之前签发的是维修前旧许可，其凭单事实保持有效；恢复期（隔离后）许可必须绑定现场准入。
    const firstIsolation=store.get('SELECT opened_at FROM isolations WHERE station=? ORDER BY opened_at ASC LIMIT 1',
      row.station);
    ensure(!firstIsolation||permit.issued_at<firstIsolation.opened_at,
      'INTEGRITY','隔离后恢复期许可缺少现场核验准入');
  }
  if (!receipt) {
    ensure(['dispatched','review'].includes(row.state),'INTEGRITY','结果状态缺少独立回执');
    return;
  }
  const station=getStation(store,row.station);
  const proof=JSON.parse(receipt.signed);
  const r=verifyReceipt(station.public,proof);
  ensure(receipt.digest===checksum(proof)&&r.permit===permit.digest&&r.reservation===row.id&&
    r.station===row.station&&r.occurredAt===receipt.occurred_at&&r.counter===receipt.station_counter&&
    r.outcome===receipt.outcome&&receipt.received_at>=receipt.occurred_at,
  'INTEGRITY','回执未对应实际签发');
  if (receipt.reviewed_at!==null) {
    const produced=r.outcome==='produced';
    ensure(receipt.reviewed_at>=receipt.received_at&&row.state===(produced?'completed':'released')&&
      receipt.review_reason===(produced?'recognize-produced':'release-unused'),
    'INTEGRITY','复核决定与实际出件不符');
  } else {
    ensure(['observed','review'].includes(row.state),'INTEGRITY','未复核结果状态不符');
  }
}

export function inspect(store,person,at,input) {
  shape(input,[],['limit']);
  ensure(person.zone===null,'DENIED','全库巡检需要跨区域审计资格');
  const limit=integer(input.limit??1000,'巡检上限',1,10000);
  const audits=[
    {name:'observations',rows:store.all('SELECT * FROM observations ORDER BY station,counter LIMIT ?',limit+1),
      check:observationCheck,id:row=>row.station+'/'+row.counter},
    {name:'fieldVerifications',rows:store.all('SELECT * FROM field_verifications ORDER BY station,id LIMIT ?',limit+1),
      check:fieldVerificationCheck,id:row=>row.station+'/'+row.id},
    {name:'reservations',rows:store.all('SELECT * FROM reservations ORDER BY id LIMIT ?',limit+1),
      check:reservationCheck,id:row=>row.id},
  ];
  const issues=[];
  const checked={};
  for (const {name,rows,check,id} of audits) {
    const entries=rows.slice(0,limit);
    checked[name]=entries.length;
    for (const entry of entries) {
      try {
        check(store,entry);
      } catch(error) {
        if (issues.length<100) issues.push({group:name,id:id(entry),code:error.code??'INTEGRITY'});
      }
    }
  }
  for (const station of store.all('SELECT id,capacity FROM stations ORDER BY id')) {
    if (occupied(store,station.id,at)>station.capacity&&issues.length<100) {
      issues.push({group:'stations',id:station.id,code:'CAPACITY'});
    }
  }
  const journal=verifyJournal(store);
  const database=store.check();
  const complete=audits.every(group=>group.rows.length<=limit);
  return {complete,journal,database,checked,issues,
    valid:complete&&journal.valid&&database.quick==='ok'&&!database.brokenLinks&&!issues.length};
}
