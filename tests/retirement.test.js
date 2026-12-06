import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { digest } from '../contract/value.js';
import { entry, issue, ROUTE, SECOND, scenario } from './scenario.js';

function directDb(path) {
  const db = new DatabaseSync(path);
  return db;
}

// Issue three confirmed notices and return the original sealed packets, captured
// before any reclaim so a replay can deliver them again afterwards.
function threeConfirmed(data) {
  issue(data.sender, 'first-op', entry('record-one'));
  issue(data.sender, 'second-op', entry('record-two'));
  issue(data.sender, 'third-op', entry('record-three'));
  const packets = data.sender.outgoing(ROUTE).items;
  const delivery = data.receiver.receive(data.pack('envelopes', packets));
  assert.deepEqual(delivery.confirmations.items.map(item => item.body.sequence), [1, 2, 3]);
  data.sender.confirm(delivery.confirmations);
  return packets;
}

function retireAll(data, through) {
  const proposal = data.sender.retire(ROUTE, through);
  const answer = data.receiver.answerRetirement(proposal.bundle);
  const accepted = data.sender.acceptRetirement(answer.bundle);
  return { proposal, answer, accepted };
}

// Issue three notices; the receiver decides all three, but only the receipts for
// positions 1 and 3 make it home. Position 2's receipt is physically withheld.
function threeWithMissingMiddleReceipt(data) {
  issue(data.sender, 'first-op', entry('record-one'));
  issue(data.sender, 'second-op', entry('record-two'));
  issue(data.sender, 'third-op', entry('record-three'));
  const packets = data.sender.outgoing(ROUTE).items;
  const delivery = data.receiver.receive(data.pack('envelopes', packets));
  const proofs = delivery.confirmations.items;
  assert.deepEqual(proofs.map(item => item.body.sequence), [1, 2, 3]);
  // Bring home receipts 1 and 3 but not 2, mirroring a lost middle acknowledgement.
  const first = data.sender.confirm(data.pack('confirmations', [proofs[0]]));
  assert.deepEqual(first.confirmed, [{ route: ROUTE, through: 1 }]);
  data.sender.confirm(data.pack('confirmations', [proofs[2]]));
  assert.equal(data.sender.route(ROUTE).confirmedThrough, 1);
  return { packets, proofs };
}

test('a confirmation gap blocks the whole interval; a confirmed later item cannot retire', t => {
  const data = scenario(t);
  threeWithMissingMiddleReceipt(data);
  const sender = data.sender;
  assert.equal(sender.position(ROUTE, 3).confirmed.outcome, 'applied');
  assert.equal(sender.position(ROUTE, 2).confirmed, null);

  // Retiring through 3 fails atomically: nothing archived, nothing deleted, no audit row.
  const auditBefore = sender.verify().audit.events;
  assert.throws(() => sender.retire(ROUTE, 3), { code: 'retirement-gap' });
  assert.equal(sender.verify().audit.events, auditBefore);
  assert.deepEqual(sender.queue(ROUTE).positions.map(row => row.sequence), [1, 2, 3]);

  // The clean prefix through 1 can retire even though later items are already confirmed.
  const proposal = sender.retire(ROUTE, 1);
  assert.equal(proposal.through, 1);
  const answer = data.receiver.answerRetirement(proposal.bundle);
  sender.acceptRetirement(answer.bundle);
  assert.equal(sender.route(ROUTE).retiredThrough, 1);
  // Sequence 2 with the missing receipt stays explicitly on the to-do list.
  assert.deepEqual(sender.queue(ROUTE).positions.map(row => row.sequence), [2, 3]);
  assert.equal(sender.queue(ROUTE).positions[0].retransmit, true);

  // Bringing the missing receipt back completes the interval and allows the full reclaim.
  const recovered = data.receiver.confirmations(ROUTE, 1, 128);
  const middle = recovered.confirmations.items.find(item => item.body.sequence === 2);
  assert.equal(sender.confirm(data.pack('confirmations', [middle])).confirmed[0].through, 3);
  const finalProposal = sender.retire(ROUTE, 3);
  assert.equal(finalProposal.from, 1);
  const finalAnswer = data.receiver.answerRetirement(finalProposal.bundle);
  sender.acceptRetirement(finalAnswer.bundle);
  assert.equal(sender.route(ROUTE).retiredThrough, 3);
  assert.equal(sender.queue(ROUTE).positions.length, 0);
  assert.doesNotThrow(() => sender.verify());
  assert.doesNotThrow(() => data.receiver.verify());
});

test('bilateral retirement keeps the chain anchor, terminal evidence and current notices', t => {
  const data = scenario(t);
  threeConfirmed(data);
  retireAll(data, 3);

  const senderRoute = data.sender.route(ROUTE);
  const receiverRoute = data.receiver.route(ROUTE);
  assert.equal(senderRoute.retiredThrough, 3);
  assert.equal(senderRoute.sentThrough, 3);
  assert.equal(senderRoute.confirmedThrough, 3);
  assert.equal(receiverRoute.retiredThrough, 3);
  assert.equal(receiverRoute.processedThrough, 3);

  // Full sealed envelopes leave the live tables on both sides.
  const senderDb = directDb(data.paths.village);
  const receiverDb = directDb(data.paths.office);
  assert.equal(senderDb.prepare('SELECT count(*) AS c FROM outgoing').get().c, 0);
  assert.equal(senderDb.prepare('SELECT count(*) AS c FROM confirmations').get().c, 0);
  assert.equal(senderDb.prepare('SELECT count(*) AS c FROM retired_outgoing').get().c, 3);
  assert.equal(receiverDb.prepare('SELECT count(*) AS c FROM inbound').get().c, 0);
  assert.equal(receiverDb.prepare('SELECT count(*) AS c FROM retired_inbound').get().c, 3);
  senderDb.close();
  receiverDb.close();

  // Compact terminal evidence stays available for every old item.
  for (const seq of [1, 2, 3]) {
    const dispatch = data.sender.position(ROUTE, seq);
    assert.equal(dispatch.retired, true);
    assert.equal(dispatch.confirmed.outcome, 'applied');
    const intake = data.receiver.position(ROUTE, seq);
    assert.equal(intake.retired, true);
    assert.equal(intake.outcome, 'applied');
  }

  // The current-matter register survives and cites archived evidence.
  const notice = data.receiver.notice(ROUTE, 'record-three');
  assert.equal(notice.entry.reference, 'record-three');
  assert.equal(notice.evidence.retired, true);
  assert.equal(notice.evidence.sequence, 3);

  // Both ledgers verify across the archived segment and the audit chain.
  const senderVerify = data.sender.verify();
  const receiverVerify = data.receiver.verify();
  assert.equal(senderVerify.totals[0].retiredThrough, 3);
  assert.equal(receiverVerify.totals[0].retiredThrough, 3);
  assert.equal(receiverVerify.totals[0].openNotices, 3);
  assert.doesNotThrow(() => data.receiver.verify(receiverVerify.audit.head));
});

test('a sealed old item replayed after reclaim is answered from the archive without re-booking', t => {
  const data = scenario(t);
  const packets = threeConfirmed(data);
  const firstPacket = packets[0];

  retireAll(data, 3);
  const before = data.receiver.verify();
  const replay = data.receiver.receive(data.pack('envelopes', [firstPacket]));

  // The original receipt comes back; nothing is buffered and the replay is explicit.
  assert.deepEqual(replay.replayed, [{ route: ROUTE, sequence: 1, digest: digest(firstPacket) }]);
  assert.equal(replay.buffered.length, 0);
  assert.equal(replay.confirmations.items.length, 1);
  assert.equal(replay.confirmations.items[0].body.sequence, 1);
  assert.equal(replay.confirmations.items[0].body.outcome, 'applied');

  // No re-booking: archive unchanged and the audit chain gains exactly one replay event.
  const after = data.receiver.verify();
  assert.equal(after.audit.events, before.audit.events + 1);
  assert.equal(after.totals[0].retiredThrough, 3);
  assert.equal(data.receiver.audit().events.at(-1).event, 'retired-replay');

  // Re-issuing the same sender operation explains the archived terminal outcome.
  const repeated = data.sender.issue({ route: ROUTE, operation: 'first-op', entry: entry('record-one') });
  assert.equal(repeated.retired, true);
  assert.equal(repeated.duplicate, true);
  assert.equal(repeated.sequence, 1);
});

test('the chain continues with a later revision after reclaim while the other route stays independent', t => {
  const data = scenario(t);
  threeConfirmed(data);
  issue(data.sender, 'side-op', entry('side-record'), { route: SECOND });
  data.other.receive(data.sender.outgoing(SECOND));

  retireAll(data, 3);

  // The independent route keeps its own sequence one and is not retired.
  assert.equal(data.other.route(SECOND).processedThrough, 1);
  assert.equal(data.other.route(SECOND).retiredThrough, 0);

  // A later revision continues the main chain at sequence 4, off the archived anchor.
  data.advance(1000);
  const revision = issue(data.sender, 'record-three-update',
    entry('record-three', { revision: 2, round: 'follow-up', observedAt: data.clock() }));
  assert.equal(revision.sequence, 4);
  const nextPacket = data.sender.outgoing(ROUTE).items[0];
  assert.equal(nextPacket.header.sequence, 4);
  const decided = data.receiver.receive(data.sender.outgoing(ROUTE));
  assert.equal(decided.confirmations.items[0].body.outcome, 'applied');
  data.sender.confirm(decided.confirmations);

  const senderRoute = data.sender.route(ROUTE);
  assert.equal(senderRoute.sentThrough, 4);
  assert.equal(senderRoute.retiredThrough, 3);
  assert.equal(senderRoute.confirmedThrough, 4);
  const receiverRoute = data.receiver.route(ROUTE);
  assert.equal(receiverRoute.processedThrough, 4);
  assert.equal(receiverRoute.retiredThrough, 3);

  // Current revision supersedes; the old revision remains queryable via archive evidence.
  assert.equal(data.receiver.notice(ROUTE, 'record-three').entry.revision, 2);
  assert.equal(data.receiver.notice(ROUTE, 'record-three', 1).evidence.retired, true);
  assert.equal(data.receiver.notice(ROUTE, 'record-three', 2).evidence.sequence, 4);
  assert.doesNotThrow(() => data.sender.verify());
  assert.doesNotThrow(() => data.receiver.verify());

  // A second, incremental retirement continues immediately after the first anchor.
  const secondProposal = data.sender.retire(ROUTE, 4);
  assert.equal(secondProposal.from, 3);
  const secondAnswer = data.receiver.answerRetirement(secondProposal.bundle);
  data.sender.acceptRetirement(secondAnswer.bundle);
  assert.equal(data.sender.route(ROUTE).retiredThrough, 4);
  assert.doesNotThrow(() => data.sender.verify());
  assert.doesNotThrow(() => data.receiver.verify());
});

test('receipts for a reclaimed interval remain re-fetchable from the compact archive', t => {
  const data = scenario(t);
  threeConfirmed(data);
  retireAll(data, 3);
  const page = data.receiver.confirmations(ROUTE, 0, 128);
  assert.deepEqual(page.confirmations.items.map(item => item.body.sequence), [1, 2, 3]);
  assert.equal(page.hasMore, false);
  assert.equal(page.next, 3);
});

test('an interrupted start leaves the initiator live and the completed reclaim survives restart', t => {
  const data = scenario(t);
  threeConfirmed(data);
  // The initiator produces a proposal (the interruption happens while it is in transit).
  const proposal = data.sender.retire(ROUTE, 3);
  // Nothing is reclaimed on either side before the answer returns.
  assert.equal(data.sender.route(ROUTE).retiredThrough, 0);
  assert.equal(data.receiver.route(ROUTE).retiredThrough, 0);
  assert.equal(directDb(data.paths.village).prepare('SELECT count(*) AS c FROM outgoing').get().c, 3);

  // Reopening the stations (simulating the interruption) loses no state.
  data.close('village');
  data.close('office');
  const sender = data.open('village');
  const receiver = data.open('office');
  const answer = receiver.answerRetirement(proposal.bundle);
  sender.acceptRetirement(answer.bundle);
  assert.equal(sender.route(ROUTE).retiredThrough, 3);
  assert.equal(receiver.route(ROUTE).retiredThrough, 3);
  assert.doesNotThrow(() => sender.verify());
  assert.doesNotThrow(() => receiver.verify());
});

test('a station cannot answer its own proposal and roles are enforced both ways', t => {
  const data = scenario(t);
  threeConfirmed(data);
  const proposal = data.sender.retire(ROUTE, 3);
  // The sender cannot self-attest; only the opposite endpoint may answer.
  assert.throws(() => data.sender.answerRetirement(proposal.bundle), { code: 'retirement-role' });
  const answer = data.receiver.answerRetirement(proposal.bundle);
  // The receiver cannot accept an attestation for a proposal it did not initiate.
  assert.throws(() => data.receiver.acceptRetirement(answer.bundle), { code: 'retirement-role' });
  // Accepting twice is rejected; the first accept already archived the interval.
  data.sender.acceptRetirement(answer.bundle);
  assert.throws(() => data.sender.acceptRetirement(answer.bundle), { code: 'retirement-duplicate' });
});

test('tampering with archived retirement evidence is detected by verification', t => {
  const data = scenario(t);
  threeConfirmed(data);
  retireAll(data, 3);
  const verified = data.receiver.verify();
  data.close('office');
  // Corrupt an archived terminal outcome after reclaim: verification must reject the
  // archive (the audit cross-reference catches the broken decided fact first).
  const db = directDb(data.paths.office);
  db.prepare("UPDATE retired_inbound SET outcome='expired' WHERE seq=1").run();
  db.close();
  const reopened = data.open('office');
  assert.throws(() => reopened.verify(verified.audit.head), { code: 'audit-reference' });
});

test('corrupting an archived receipt signature breaks ledger confirmation verification', t => {
  const data = scenario(t);
  threeConfirmed(data);
  retireAll(data, 3);
  const verified = data.receiver.verify();
  data.close('office');
  const db = directDb(data.paths.office);
  const broken = JSON.stringify({ body: {}, signature: randomBytes(64).toString('base64url') });
  db.prepare('UPDATE retired_inbound SET receipt=? WHERE seq=2').run(broken);
  db.close();
  const reopened = data.open('office');
  assert.throws(() => reopened.verify(verified.audit.head), { code: 'invalid-fields' });
});

test('a foreign or altered retirement signature is rejected before any reclaim', t => {
  const data = scenario(t);
  threeConfirmed(data);
  const proposal = data.sender.retire(ROUTE, 3);

  // Changing the interval breaks semantic validation before any reclaim happens.
  const altered = structuredClone(proposal.bundle);
  altered.items[0].body.through = 2;
  assert.throws(() => data.receiver.answerRetirement(altered), { code: 'retirement-interval' });

  // Forging the signature while keeping the body is caught by signature authentication.
  const forged = structuredClone(proposal.bundle);
  forged.items[0].signature = randomBytes(64).toString('base64url');
  assert.throws(() => data.receiver.answerRetirement(forged), { code: 'invalid-retirement-signature' });

  // Nothing was archived on the receiver after the rejected answers.
  assert.equal(data.receiver.route(ROUTE).retiredThrough, 0);
  assert.equal(directDb(data.paths.office).prepare('SELECT count(*) AS c FROM inbound').get().c, 3);
});
