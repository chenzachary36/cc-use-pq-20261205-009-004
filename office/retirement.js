import { routeFor } from '../contract/directory.js';
import { GENESIS, int, requireThat, serialize } from '../contract/value.js';
import { record } from '../storage/audit.js';
import { routeState } from '../storage/database.js';
import { bundle } from '../transport/bundle.js';
import {
  POSITION_LIMIT, makeAttestation, makeProposal, readAttestation, readProposal,
} from '../transport/retire.js';

export function lastRetirement(q, routeName) {
  return q.get('SELECT * FROM retirements WHERE route=? ORDER BY through_seq DESC LIMIT 1', routeName);
}

function baseline(q, route) {
  const previous = lastRetirement(q, route.name);
  return {
    from: previous?.through_seq ?? 0,
    anchor: previous?.anchor_digest ?? GENESIS,
  };
}

// The retired prefix must be contiguous and every position must already carry its
// terminal proof on the local side. A single missing receipt or undecided position
// blocks the whole interval and nothing is written.
function checkProposal(q, route, side, body) {
  const base = baseline(q, route);
  requireThat(body.from === base.from, 'retirement-interval',
    'Retirement must continue immediately after the last retired interval');
  requireThat(body.through - body.from <= POSITION_LIMIT, 'retirement-interval',
    'Retirement interval exceeds the transfer limit');
  let expected = base.anchor;
  for (const item of body.positions) {
    if (side === 'sender') {
      const row = q.get(`SELECT o.digest, c.seq AS confirmed FROM outgoing o
        LEFT JOIN confirmations c ON c.route=o.route AND c.seq=o.seq
        WHERE o.route=? AND o.seq=?`, route.name, item.sequence);
      requireThat(row && row.digest === item.envelope && row.confirmed !== null,
        'retirement-gap', 'An unconfirmed dispatch cannot be retired');
    } else {
      const row = q.get('SELECT digest, outcome FROM inbound WHERE route=? AND seq=?',
        route.name, item.sequence);
      requireThat(row && row.digest === item.envelope && row.outcome !== null,
        'retirement-gap', 'An undecided intake cannot be retired');
    }
    if (item.sequence > body.from + 1) {
      requireThat(item.sequence === expected.seq + 1, 'retirement-interval',
        'Retirement positions are not contiguous');
    }
    expected = { seq: item.sequence, digest: item.envelope };
  }
  requireThat(expected.digest === body.anchor && expected.seq === body.through,
    'retirement-anchor', 'Retirement anchor does not match the locally recorded chain');
}

function localPositions(q, route, side, from, through) {
  if (side === 'sender') {
    return q.all(`SELECT o.seq AS sequence, o.digest AS envelope FROM outgoing o
      LEFT JOIN confirmations c ON c.route=o.route AND c.seq=o.seq
      WHERE o.route=? AND o.seq>? AND o.seq<=? ORDER BY o.seq`, route.name, from, through)
      .map(row => ({ sequence: row.sequence, envelope: row.envelope }));
  }
  return q.all('SELECT seq AS sequence, digest AS envelope FROM inbound WHERE route=? AND seq>? AND seq<=? ORDER BY seq',
    route.name, from, through).map(row => ({ sequence: row.sequence, envelope: row.envelope }));
}

function storeRetirement(q, route, body, proposalDocument, proposalFingerprint,
  attestationDocument, attestationFingerprint, now) {
  q.run('INSERT INTO retirements VALUES (?,?,?,?,?,?,?,?,?,?)', route.name,
    body.through, body.from, body.anchor, body.initiator,
    proposalFingerprint, serialize(proposalDocument), attestationFingerprint,
    serialize(attestationDocument), now);
}

function reclaimSender(q, route, from, through) {
  const rows = q.all('SELECT * FROM outgoing WHERE route=? AND seq>? AND seq<=? ORDER BY seq',
    route.name, from, through);
  requireThat(rows.length === through - from, 'retirement-gap', 'Retirement interval skips a dispatch');
  for (const row of rows) {
    const proof = q.get('SELECT * FROM confirmations WHERE route=? AND seq=?', route.name, row.seq);
    requireThat(proof, 'retirement-gap', 'An unconfirmed dispatch cannot be retired');
    q.run('INSERT INTO retired_outgoing VALUES (?,?,?,?,?,?,?,?)', route.name, row.seq, row.digest,
      row.entry_digest, row.sent_at, row.expires_at, row.operation, proof.outcome);
    q.run('INSERT INTO retired_confirmations VALUES (?,?,?,?,?,?)', route.name, proof.seq,
      proof.digest, proof.document, proof.learned_at, proof.outcome);
    q.run('DELETE FROM confirmations WHERE route=? AND seq=?', route.name, row.seq);
    q.run('DELETE FROM outgoing WHERE route=? AND seq=?', route.name, row.seq);
  }
  q.run('UPDATE routes SET retired_seq=? WHERE name=?', through, route.name);
}

function reclaimReceiver(q, route, from, through) {
  const rows = q.all('SELECT * FROM inbound WHERE route=? AND seq>? AND seq<=? ORDER BY seq',
    route.name, from, through);
  requireThat(rows.length === through - from, 'retirement-gap', 'Retirement interval skips an intake');
  for (const row of rows) {
    requireThat(row.outcome !== null && row.receipt !== null, 'retirement-gap',
      'An undecided intake cannot be retired');
    q.run('INSERT INTO retired_inbound VALUES (?,?,?,?,?,?,?,?)', route.name, row.seq, row.digest,
      row.arrived_at, row.outcome, row.receipt, row.receipt_digest, row.decided_at);
    q.run('DELETE FROM inbound WHERE route=? AND seq=?', route.name, row.seq);
  }
  q.run('UPDATE routes SET retired_seq=? WHERE name=?', through, route.name);
}

export function proposeRetirement(db, context, routeName, rawThrough, now) {
  const route = routeFor(context, routeName, context.local.name === context.trusted.routes.get(routeName).sender ? 'sender' : 'receiver');
  const through = int(rawThrough, 'retirement end', 1);
  return db.write(now, q => {
    const base = baseline(q, route);
    const state = routeState(q, route);
    requireThat(through > base.from && through <= state.head_seq, 'retirement-interval',
      'Retirement end must lie inside the recorded chain');
    const positions = localPositions(q, route, state.side, base.from, through);
    if (state.side === 'sender') {
      const missing = q.get(`SELECT o.seq FROM outgoing o
        LEFT JOIN confirmations c ON c.route=o.route AND c.seq=o.seq
        WHERE o.route=? AND o.seq>? AND o.seq<=? AND c.seq IS NULL ORDER BY o.seq LIMIT 1`,
        route.name, base.from, through);
      requireThat(!missing, 'retirement-gap',
        `Sequence ${missing?.seq} still lacks receiver confirmation; it must stay on the queue`);
    } else {
      const pending = q.get('SELECT seq FROM inbound WHERE route=? AND seq>? AND seq<=? AND outcome IS NULL ORDER BY seq LIMIT 1',
        route.name, base.from, through);
      requireThat(!pending, 'retirement-gap',
        `Sequence ${pending?.seq} is not decided; it cannot be retired`);
    }
    requireThat(positions.length === through - base.from &&
      positions.every((item, index) => item.sequence === base.from + index + 1),
      'retirement-interval', 'Retirement interval is not contiguous on the local chain');
    const anchor = positions.at(-1).envelope;
    const { document, fingerprint } = makeProposal(context, route, {
      from: base.from, through, anchor, positions, proposedAt: now,
    });
    record(q, now, route, 'retirement-requested', through, anchor, { evidence: fingerprint });
    return { route: route.name, from: base.from, through, anchor, proposalFingerprint: fingerprint,
      bundle: bundle(context.trusted.document.network, 'retirement-proposal', [document]) };
  });
}

export function answerRetirement(db, context, raw, now) {
  const proposal = readProposal(context, raw);
  const route = proposal.route;
  const side = route.sender === context.local.name ? 'sender' : 'receiver';
  requireThat(proposal.body.initiator !== context.local.name, 'retirement-role',
    'The opposite endpoint must answer a retirement proposal');
  return db.write(now, q => {
    checkProposal(q, route, side, proposal.body);
    const { document: attestation, fingerprint } = makeAttestation(context, route,
      proposal.body, proposal.fingerprint, now);
    storeRetirement(q, route, proposal.body, proposal.document, proposal.fingerprint,
      attestation, fingerprint, now);
    if (side === 'sender') reclaimSender(q, route, proposal.body.from, proposal.body.through);
    else reclaimReceiver(q, route, proposal.body.from, proposal.body.through);
    record(q, now, route, 'retirement-reclaimed', proposal.body.through, proposal.body.anchor,
      { evidence: fingerprint });
    return { route: route.name, from: proposal.body.from, through: proposal.body.through,
      anchor: proposal.body.anchor, attestationFingerprint: fingerprint,
      bundle: bundle(context.trusted.document.network, 'retirement-attestation',
        [{ proposal: proposal.document, attestation }]) };
  });
}

export function acceptRetirement(db, context, raw, now) {
  const { proposal, attestation } = readAttestation(context, raw);
  const route = proposal.route;
  const side = route.sender === context.local.name ? 'sender' : 'receiver';
  requireThat(proposal.body.initiator === context.local.name && attestation.body.attester !== context.local.name,
    'retirement-role', 'Only the proposal initiator can accept this attestation');
  return db.write(now, q => {
    const prior = q.get('SELECT 1 FROM retirements WHERE route=? AND proposal_digest=?',
      route.name, proposal.fingerprint);
    requireThat(!prior, 'retirement-duplicate', 'This retirement was already recorded locally');
    checkProposal(q, route, side, proposal.body);
    storeRetirement(q, route, proposal.body, proposal.document, proposal.fingerprint,
      attestation.document, attestation.fingerprint, now);
    if (side === 'sender') reclaimSender(q, route, proposal.body.from, proposal.body.through);
    else reclaimReceiver(q, route, proposal.body.from, proposal.body.through);
    record(q, now, route, 'retirement-reclaimed', proposal.body.through, proposal.body.anchor,
      { evidence: attestation.fingerprint });
    return { route: route.name, from: proposal.body.from, through: proposal.body.through,
      anchor: proposal.body.anchor, attestationFingerprint: attestation.fingerprint };
  });
}

// After retirement a sealed envelope may arrive again from the field. The compact
// archive proves the original handling, so the original receipt is returned without
// re-registering anything or requiring the deleted full envelope.
export function findRetiredInbound(q, route, fingerprint) {
  return q.get('SELECT * FROM retired_inbound WHERE route=? AND digest=?', route.name, fingerprint);
}
