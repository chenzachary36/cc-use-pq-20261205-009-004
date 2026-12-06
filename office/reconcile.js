import { allowed, disposition, notice as validateNotice } from '../contract/notice.js';
import { digest, GENESIS, parse, requireThat, serialize } from '../contract/value.js';
import { authenticateConfirmation, bindConfirmation } from '../transport/confirm.js';
import { authenticateEnvelope, enforceArrival, unsealNotice } from '../transport/seal.js';
import { authenticateProposal, authenticateAttestation } from '../transport/retire.js';
import { readyNotice } from './register.js';

const PAGE = 64;
const ENVELOPE_SIZE = 10_000;
const RECEIPT_SIZE = 4096;

function authenticateStored(context, route, row, side) {
  const item = authenticateEnvelope(context, parse(row.envelope, 'stored envelope', ENVELOPE_SIZE), side);
  requireThat(item.fingerprint === row.digest && item.route.name === route.name && item.header.sequence === row.seq,
    'ledger-binding', 'Stored envelope is not bound to its recorded position');
  return item;
}

function requireDispatchEvent(q, route, row, event, at, evidence = null) {
  const { count } = q.get(`SELECT count(*) AS count FROM audit WHERE route=? AND seq=? AND envelope=?
    AND event=? AND at=? AND evidence IS ?`, route.name, row.seq, row.digest, event, at, evidence);
  // A quarantined proposal may be retransmitted. A live item must have at least one admission.
  const matches = event === 'received' ? count >= 1 : count === 1;
  requireThat(matches, 'ledger-event', `Position ${row.seq} is missing its expected ${event} evidence`);
}

function checkSendRow(q, context, route, row, chain) {
  const item = authenticateStored(context, route, row, 'sender');
  const { header } = item;
  requireThat(header.previous === chain && header.issuedAt === row.sent_at && header.expiresAt === row.expires_at,
    'ledger-chain', 'Queued envelope does not extend the sender chain');
  const entry = unsealNotice(context, item);
  requireThat(digest(entry) === row.entry_digest && allowed(route, entry) && entry.observedAt <= row.sent_at,
    'ledger-dispatch', 'Queued content differs from the original dispatch');
  requireDispatchEvent(q, route, row, 'queued', row.sent_at);
  const recorded = q.get('SELECT * FROM confirmations WHERE route=? AND seq=?', route.name, row.seq);
  if (recorded) {
    const receipt = authenticateConfirmation(context, parse(recorded.document, 'stored confirmation', RECEIPT_SIZE));
    bindConfirmation(receipt, header, item.fingerprint, recorded.learned_at);
    requireThat(receipt.fingerprint === recorded.digest && receipt.body.outcome === recorded.outcome,
      'ledger-confirmation', 'A recorded acknowledgement no longer matches its signed evidence');
    requireDispatchEvent(q, route, row, 'confirmed', recorded.learned_at, receipt.fingerprint);
  }
  return { head: item.fingerprint, hasReceipt: !!recorded };
}

function verifyRetirementDocuments(q, context, route, record) {
  const proposal = authenticateProposal(context, parse(record.proposal_document, 'retirement proposal', ENVELOPE_SIZE));
  const attestation = authenticateAttestation(context, parse(record.attestation_document, 'retirement attestation', ENVELOPE_SIZE));
  requireThat(proposal.fingerprint === record.proposal_digest &&
    attestation.fingerprint === record.attestation_digest,
    'retirement-evidence', 'Stored retirement documents no longer match their signed evidence');
  requireThat(attestation.body.proposal === proposal.fingerprint &&
    attestation.body.route === route.name && proposal.body.route === route.name &&
    attestation.body.from === record.from_seq && attestation.body.through === record.through_seq &&
    attestation.body.anchor === record.anchor_digest &&
    proposal.body.anchor === record.anchor_digest,
    'retirement-binding', 'Retirement attestation does not answer the stored proposal');
  return { proposal, attestation };
}

function verifyRetirementEvents(q, route, record, localStation) {
  const reclaimed = q.get(`SELECT count(*) AS count FROM audit WHERE route=? AND event='retirement-reclaimed'
    AND seq=? AND envelope=? AND evidence=?`, route.name, record.through_seq, record.anchor_digest, record.attestation_digest);
  requireThat(reclaimed.count === 1, 'ledger-event',
    'Retirement is missing its audited reclaim evidence');
  // Only the initiator emits the proposal event; the counterpart learns the proposal
  // through the signed bundle and records the reclaim.
  if (record.initiator === localStation) {
    const requested = q.get(`SELECT count(*) AS count FROM audit WHERE route=? AND event='retirement-requested'
      AND seq=? AND envelope=? AND evidence=?`, route.name, record.through_seq, record.anchor_digest, record.proposal_digest);
    requireThat(requested.count === 1, 'ledger-event', 'Retirement is missing its audited proposal evidence');
  }
}

function verifySenderArchive(q, context, route, record, anchor) {
  const rows = q.all('SELECT * FROM retired_outgoing WHERE route=? AND seq>? AND seq<=? ORDER BY seq',
    route.name, record.from_seq, record.through_seq);
  requireThat(rows.length === record.through_seq - record.from_seq, 'retirement-evidence',
    'Archived retirement interval is not complete');
  let sequence = record.from_seq;
  let head = anchor;
  for (const row of rows) {
    requireThat(row.seq === sequence + 1, 'ledger-chain', 'Archived sender chain skips a dispatch');
    const proof = q.get('SELECT * FROM retired_confirmations WHERE route=? AND seq=?', route.name, row.seq);
    requireThat(proof && proof.outcome === row.outcome && proof.digest, 'retirement-evidence',
      'Retired dispatch is missing its archived confirmation');
    const receipt = authenticateConfirmation(context, parse(proof.document, 'archived confirmation', RECEIPT_SIZE));
    requireThat(receipt.fingerprint === proof.digest && receipt.body.outcome === proof.outcome &&
      receipt.body.envelope === row.digest && receipt.body.sequence === row.seq,
      'ledger-confirmation', 'Archived acknowledgement does not match the retired dispatch');
    head = row.digest;
    sequence = row.seq;
  }
  requireThat(head === record.anchor_digest && sequence === record.through_seq, 'retirement-anchor',
    'Archived sender chain does not rebuild the retirement anchor');
  return { head, sequence };
}

export function reconcileSender(q, context, route, stored) {
  const retirements = q.all('SELECT * FROM retirements WHERE route=? ORDER BY through_seq', route.name);
  let head = GENESIS;
  let sequence = 0;
  let confirmed = 0;
  for (const record of retirements) {
    requireThat(record.from_seq === sequence, 'retirement-interval',
      'Retirement interval does not continue the archived chain');
    verifyRetirementDocuments(q, context, route, record);
    verifyRetirementEvents(q, route, record, context.local.name);
    const rebuilt = verifySenderArchive(q, context, route, record, head);
    head = rebuilt.head;
    sequence = rebuilt.sequence;
    confirmed += record.through_seq - record.from_seq;
  }
  requireThat(sequence === stored.retired_seq, 'retirement-anchor',
    'Archived frontier differs from the stored retirement pointer');
  let contiguous = sequence;
  while (sequence < stored.head_seq) {
    const rows = q.all('SELECT * FROM outgoing WHERE route=? AND seq>? ORDER BY seq LIMIT ?', route.name, sequence, PAGE);
    requireThat(rows.length > 0, 'ledger-chain', 'Sender chain ends before its stored frontier');
    for (const row of rows) {
      requireThat(row.seq === sequence + 1, 'ledger-chain', 'Sender chain skips a dispatch');
      const checked = checkSendRow(q, context, route, row, head);
      head = checked.head;
      sequence = row.seq;
      if (checked.hasReceipt) {
        confirmed += 1;
        if (contiguous === sequence - 1) contiguous = sequence;
      }
    }
  }
  requireThat(sequence === stored.head_seq && head === stored.head_digest && contiguous === stored.confirmed_seq,
    'ledger-frontier', 'Rebuilt sender frontier differs from the stored frontier');
  return { route: route.name, committedPositions: sequence, confirmed, confirmedThrough: contiguous,
    retiredThrough: stored.retired_seq };
}

function replayNotice(context, item, now, latest) {
  const admitted = readyNotice(context, item, now);
  if (!admitted.entry) return admitted;
  const { entry } = admitted;
  const decision = disposition(latest.get(entry.reference), entry);
  return { outcome: decision.code, entry, checksum: decision.checksum };
}

function compareApplied(q, route, row, decision, latest) {
  const database = q.get('SELECT * FROM notices WHERE route=? AND seq=?', route.name, row.seq);
  if (decision.outcome !== 'applied') {
    requireThat(!database, 'ledger-notice', 'An unapplied delivery appears in the local notice register');
    return;
  }
  const { entry, checksum } = decision;
  requireThat(database && database.checksum === checksum && database.reference === entry.reference &&
    database.revision === entry.revision && database.kind === entry.kind && database.classification === entry.classification &&
    database.round === entry.round && database.observed_at === entry.observedAt && database.entry === serialize(entry),
    'ledger-notice', 'An applied delivery does not match its stored notice');
  latest.set(entry.reference, { ...entry, checksum });
}

function checkReceiveRow(q, context, route, row, chain, latest) {
  const item = authenticateStored(context, route, row, 'receiver');
  requireThat(item.header.previous === chain && row.previous === chain,
    'ledger-chain', 'Processed envelope does not extend the receiver chain');
  enforceArrival(item, row.arrived_at);
  requireDispatchEvent(q, route, row, 'received', row.arrived_at);
  const receipt = authenticateConfirmation(context, parse(row.receipt, 'stored receipt', RECEIPT_SIZE), 'receiver');
  bindConfirmation(receipt, item.header, item.fingerprint, row.decided_at);
  requireThat(receipt.body.receivedAt === row.arrived_at && receipt.body.decidedAt === row.decided_at &&
    receipt.body.outcome === row.outcome && receipt.fingerprint === row.receipt_digest,
    'ledger-confirmation', 'Terminal state differs from the locally signed confirmation');
  requireDispatchEvent(q, route, row, 'decided', row.decided_at, receipt.fingerprint);
  const decision = replayNotice(context, item, row.decided_at, latest);
  requireThat(decision.outcome === row.outcome, 'ledger-disposition', 'Historical reason does not match the original intake facts');
  compareApplied(q, route, row, decision, latest);
  return item.fingerprint;
}

function verifyReceiverArchive(q, context, route, record, anchor, latest) {
  const rows = q.all('SELECT * FROM retired_inbound WHERE route=? AND seq>? AND seq<=? ORDER BY seq',
    route.name, record.from_seq, record.through_seq);
  requireThat(rows.length === record.through_seq - record.from_seq, 'retirement-evidence',
    'Archived retirement interval is not complete');
  let sequence = record.from_seq;
  let head = anchor;
  let lastDecision = 0;
  for (const row of rows) {
    requireThat(row.seq === sequence + 1 && row.decided_at >= lastDecision, 'ledger-chain',
      'Archived receive sequence or terminal time is inconsistent');
    const receipt = authenticateConfirmation(context, parse(row.receipt, 'archived receipt', RECEIPT_SIZE), 'receiver');
    requireThat(receipt.fingerprint === row.receipt_digest && receipt.body.outcome === row.outcome &&
      receipt.body.envelope === row.digest && receipt.body.sequence === row.seq &&
      receipt.body.receivedAt === row.arrived_at && receipt.body.decidedAt === row.decided_at,
      'ledger-confirmation', 'Archived receipt does not match the retired intake');
    // Applied notices stay in the register. Load their full content so later revisions
    // can still be checked against the archived predecessor after the sealed text is gone.
    const applied = q.get('SELECT * FROM notices WHERE route=? AND seq=?', route.name, row.seq);
    if (applied) {
      requireThat(row.outcome === 'applied', 'ledger-notice',
        'A registered notice points at a retired delivery that was not applied');
      const entry = validateNotice(parse(applied.entry, 'archived notice', 4096));
      requireThat(entry.reference === applied.reference && entry.revision === applied.revision,
        'ledger-notice', 'Archived notice no longer matches its register row');
      latest.set(entry.reference, { ...entry, checksum: applied.checksum });
    }
    head = row.digest;
    sequence = row.seq;
    lastDecision = row.decided_at;
  }
  requireThat(head === record.anchor_digest && sequence === record.through_seq, 'retirement-anchor',
    'Archived receiver chain does not rebuild the retirement anchor');
  return { head, sequence, lastDecision };
}

export function reconcileReceiver(q, context, route, stored) {
  const latest = new Map();
  const retirements = q.all('SELECT * FROM retirements WHERE route=? ORDER BY through_seq', route.name);
  let head = GENESIS;
  let sequence = 0;
  let lastDecision = 0;
  for (const record of retirements) {
    requireThat(record.from_seq === sequence, 'retirement-interval',
      'Retirement interval does not continue the archived chain');
    verifyRetirementDocuments(q, context, route, record);
    verifyRetirementEvents(q, route, record, context.local.name);
    const rebuilt = verifyReceiverArchive(q, context, route, record, head, latest);
    head = rebuilt.head;
    sequence = rebuilt.sequence;
    lastDecision = rebuilt.lastDecision;
  }
  requireThat(sequence === stored.retired_seq, 'retirement-anchor',
    'Archived frontier differs from the stored retirement pointer');
  while (sequence < stored.head_seq) {
    const rows = q.all(`SELECT * FROM inbound WHERE route=? AND seq>? AND outcome IS NOT NULL
      ORDER BY seq LIMIT ?`, route.name, sequence, PAGE);
    requireThat(rows.length > 0, 'ledger-chain', 'Receiver chain ends before its stored frontier');
    for (const row of rows) {
      requireThat(row.seq === sequence + 1 && row.decided_at >= lastDecision,
        'ledger-chain', 'A receive sequence or terminal time is inconsistent');
      head = checkReceiveRow(q, context, route, row, head, latest);
      sequence = row.seq;
      lastDecision = row.decided_at;
    }
  }
  requireThat(sequence === stored.head_seq && head === stored.head_digest,
    'ledger-frontier', 'Rebuilt receiver frontier differs from the stored frontier');
  const pending = q.all('SELECT * FROM inbound WHERE route=? AND outcome IS NULL ORDER BY seq', route.name);
  for (const row of pending) {
    const item = authenticateStored(context, route, row, 'receiver');
    enforceArrival(item, row.arrived_at);
    requireThat(row.previous === item.header.previous && row.seq > sequence + 1 && row.seq <= sequence + route.maxGap + 1,
      'ledger-pending', 'Buffered envelope no longer fits the recorded receive gap');
    requireDispatchEvent(q, route, row, 'received', row.arrived_at);
  }
  const openNotices = q.get('SELECT count(DISTINCT reference) AS count FROM notices WHERE route=?', route.name).count;
  return { route: route.name, committedPositions: sequence, pending: pending.length, openNotices,
    retiredThrough: stored.retired_seq };
}
