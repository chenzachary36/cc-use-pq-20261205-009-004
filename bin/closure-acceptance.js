import assert from 'node:assert/strict';
import { mkdtempSync, chmodSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { serialize } from '../contract/value.js';

const CLI = fileURLToPath(new URL('visit-exchange.js', import.meta.url));
const NETWORK = 'closure-county';
const MAIN = 'field-to-intake';
const SIDE = 'field-to-archive';
const STATIONS = ['field', 'intake', 'archive'];

const ROOT = mkdtempSync(join(tmpdir(), `visit-closure-${process.pid}-`));

function run(args) {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf-8', timeout: 10_000 });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`command failed: ${args.join(' ')}\n${result.stderr}`);
  }
  return JSON.parse(result.stdout);
}

function expectFail(args, code) {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf-8', timeout: 10_000 });
  assert.notEqual(result.status, 0, `expected ${code} but command succeeded`);
  const diagnostics = result.stderr.split('\n').filter(line => line.startsWith('{'));
  const payload = JSON.parse(diagnostics.at(-1));
  assert.equal(payload.code, code);
  return payload;
}

const paths = {};
function stationArgs(name) {
  return ['--db', paths[`${name}.db`], '--directory', paths.directory, '--credentials', paths[`${name}.cred`]];
}
function write(name, document) {
  const file = join(ROOT, name);
  writeFileSync(file, `${serialize(document)}\n`);
  return file;
}
let observedAt = Date.now() - 60_000;
function notice(reference, revision, round) {
  return { reference, revision, kind: 'service-request', classification: 'field',
    round, observedAt, summary: `Synthetic closure record ${reference} rev ${revision}` };
}

function provision() {
  for (const name of STATIONS) paths[`${name}.db`] = join(ROOT, `${name}.db`);
  paths.directory = join(ROOT, 'directory.json');
  const pairs = Object.fromEntries(STATIONS.map(name => [name, generateKeyPairSync('ed25519')]));
  const routes = [
    { name: MAIN, sender: 'field', receiver: 'intake', kinds: ['service-request'], classes: ['field'],
      lifetimeMs: 90_000, futureSkewMs: 1000, maxGap: 4, maxOpen: 8 },
    { name: SIDE, sender: 'field', receiver: 'archive', kinds: ['service-request'], classes: ['field'],
      lifetimeMs: 90_000, futureSkewMs: 1000, maxGap: 4, maxOpen: 8 },
  ];
  const keys = Object.fromEntries(routes.map(route => [route.name, randomBytes(32).toString('base64url')]));
  const document = {
    version: 1, network: NETWORK,
    stations: STATIONS.map(name => ({ name,
      publicKey: pairs[name].publicKey.export({ format: 'der', type: 'spki' }).toString('base64url') })),
    routes,
  };
  writeFileSync(paths.directory, `${serialize(document)}\n`);
  for (const name of STATIONS) {
    paths[`${name}.cred`] = join(ROOT, `${name}.credentials.json`);
    const credentials = {
      station: name,
      privateKey: pairs[name].privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url'),
      routeKeys: routes.filter(route => [route.sender, route.receiver].includes(name))
        .map(route => ({ route: route.name, key: keys[route.name] })),
    };
    writeFileSync(paths[`${name}.cred`], `${serialize(credentials)}\n`, { mode: 0o600 });
    chmodSync(paths[`${name}.cred`], 0o600);
    run(['init', ...stationArgs(name)]);
  }
  return document;
}

function issue(station, route, operation, entry) {
  const input = write(`${operation}.request.json`, { route, operation, entry });
  return run(['issue', ...stationArgs(station), '--input', input]);
}

function main() {
  provision();
  const log = [];

  // Three transfers on the main route and one on the independent route.
  issue('field', MAIN, 'item-1', notice('matter-a', 1, 'initial')); observedAt += 100;
  issue('field', MAIN, 'item-2', notice('matter-b', 1, 'initial')); observedAt += 100;
  issue('field', MAIN, 'item-3', notice('matter-c', 1, 'initial')); observedAt += 100;
  issue('field', SIDE, 'side-1', notice('side-matter', 1, 'initial'));

  // Deliver all three main items; the intake station decides and signs every receipt.
  const envelopesFile = write('main-envelopes.json', run(['outgoing', ...stationArgs('field'), '--route', MAIN]));
  const delivery = run(['receive', ...stationArgs('intake'), '--input', envelopesFile]);
  assert.deepEqual(delivery.confirmations.items.map(item => item.body.sequence), [1, 2, 3]);
  // The independent route is handled by a different station and stays separate.
  const sideFile = write('side-envelopes.json', run(['outgoing', ...stationArgs('field'), '--route', SIDE]));
  run(['receive', ...stationArgs('archive'), '--input', sideFile]);

  // The second receipt is lost in transit: only receipts 1 and 3 come home.
  const proofs = delivery.confirmations.items;
  run(['confirm', ...stationArgs('field'), '--input', write('proof-1.json',
    { version: 1, network: NETWORK, kind: 'confirmations', items: [proofs[0]] })]);
  run(['confirm', ...stationArgs('field'), '--input', write('proof-3.json',
    { version: 1, network: NETWORK, kind: 'confirmations', items: [proofs[2]] })]);
  const fieldRoute = run(['route', ...stationArgs('field'), '--route', MAIN]);
  assert.equal(fieldRoute.confirmedThrough, 1);
  log.push({ stage: 'receipts-home', confirmedThrough: fieldRoute.confirmedThrough,
    unconfirmed: fieldRoute.unconfirmed, note: 'receipt 2 is missing' });

  // First closure attempt through 3 must fail: the confirmation gap cannot be retired.
  const gap = expectFail(['retire', ...stationArgs('field'), '--route', MAIN, '--through', '3'], 'retirement-gap');
  log.push({ stage: 'closure-blocked', code: gap.code, error: gap.error });

  // A clean prefix through 1 can still close while the gap stays on the queue.
  const proposal1 = run(['retire', ...stationArgs('field'), '--route', MAIN, '--through', '1']);
  const answer1 = run(['answerRetirement', ...stationArgs('intake'),
    '--input', write('proposal-1.json', proposal1.bundle)]);
  run(['acceptRetirement', ...stationArgs('field'), '--input', write('answer-1.json', answer1.bundle)]);
  log.push({ stage: 'prefix-closed', retiredThrough: run(['route', ...stationArgs('field'), '--route', MAIN]).retiredThrough });

  // Interruption: stations close. On reopen, fetch the missing receipt 2 from the
  // receiver archive-equivalent live store and bring it home.
  const recovered = run(['confirmations', ...stationArgs('intake'), '--route', MAIN, '--after', '1']);
  const middle = recovered.confirmations.items.find(item => item.body.sequence === 2);
  assert.ok(middle, 'missing receipt 2 must be re-fetchable from the receiver');
  run(['confirm', ...stationArgs('field'), '--input', write('proof-2-recovered.json',
    { version: 1, network: NETWORK, kind: 'confirmations', items: [middle] })]);
  assert.equal(run(['route', ...stationArgs('field'), '--route', MAIN]).confirmedThrough, 3);

  // Now the remaining interval (2..3) closes, anchored immediately after the first.
  const proposal2 = run(['retire', ...stationArgs('field'), '--route', MAIN, '--through', '3']);
  assert.equal(proposal2.from, 1);
  const answer2 = run(['answerRetirement', ...stationArgs('intake'),
    '--input', write('proposal-2.json', proposal2.bundle)]);
  run(['acceptRetirement', ...stationArgs('field'), '--input', write('answer-2.json', answer2.bundle)]);
  const closed = run(['route', ...stationArgs('field'), '--route', MAIN]);
  assert.equal(closed.retiredThrough, 3);
  assert.equal(closed.confirmedThrough, 3);
  log.push({ stage: 'interval-closed', retiredThrough: closed.retiredThrough });

  // Read back what actually remains: compact terminal evidence, no full sealed text.
  const position1 = run(['position', ...stationArgs('field'), '--route', MAIN, '--sequence', '1']);
  assert.equal(position1.retired, true);
  assert.equal(position1.confirmed.outcome, 'applied');
  const intakePosition = run(['position', ...stationArgs('intake'), '--route', MAIN, '--sequence', '2']);
  assert.equal(intakePosition.retired, true);
  const matterC = run(['notice', ...stationArgs('intake'), '--route', MAIN, '--reference', 'matter-c']);
  assert.equal(matterC.evidence.retired, true);
  log.push({ stage: 'readback', position1: position1.confirmed.outcome,
    noticeEvidence: matterC.evidence, queueLength: run(['queue', ...stationArgs('field'), '--route', MAIN]).positions.length });

  // A later revision continues the chain at sequence 4 off the archived anchor.
  observedAt += 1000;
  issue('field', MAIN, 'item-4-revision', notice('matter-c', 2, 'follow-up'));
  const nextEnvelopes = write('next-envelopes.json', run(['outgoing', ...stationArgs('field'), '--route', MAIN]));
  assert.equal(run(['outgoing', ...stationArgs('field'), '--route', MAIN]).items[0].header.sequence, 4);
  const nextDelivery = run(['receive', ...stationArgs('intake'), '--input', nextEnvelopes]);
  assert.equal(nextDelivery.confirmations.items[0].body.outcome, 'applied');
  run(['confirm', ...stationArgs('field'), '--input', write('proof-4.json', nextDelivery.confirmations)]);
  const latest = run(['notice', ...stationArgs('intake'), '--route', MAIN, '--reference', 'matter-c']);
  assert.equal(latest.entry.revision, 2);
  const oldRevision = run(['notice', ...stationArgs('intake'), '--route', MAIN, '--reference', 'matter-c', '--revision', '1']);
  assert.equal(oldRevision.evidence.retired, true);
  log.push({ stage: 'revision', sequence: 4, currentRevision: latest.entry.revision,
    oldRevisionEvidence: oldRevision.evidence.sequence });

  // An old sealed item (captured before reclaim) arrives again: explained, not re-booked.
  const replay = run(['receive', ...stationArgs('intake'), '--input', write('replay-old.json',
    { version: 1, network: NETWORK, kind: 'envelopes', items: [readEnvelope(envelopesFile, 1)] })]);
  assert.deepEqual(replay.replayed.map(item => item.sequence), [1]);
  assert.equal(replay.confirmations.items[0].body.sequence, 1);
  assert.equal(replay.confirmations.items[0].body.outcome, 'applied');
  assert.equal(replay.buffered.length, 0);
  log.push({ stage: 'old-item-replay', replayed: replay.replayed, rebooked: false });

  // The other route was never affected by the main route closure.
  const sideRoute = run(['route', ...stationArgs('archive'), '--route', SIDE]);
  assert.equal(sideRoute.processedThrough, 1);
  assert.equal(sideRoute.retiredThrough, 0);
  log.push({ stage: 'independent-route', route: SIDE, processedThrough: sideRoute.processedThrough,
    retiredThrough: sideRoute.retiredThrough });

  // Both ledgers verify end to end, including the archived segments and audit chain.
  const fieldVerify = run(['verify', ...stationArgs('field')]);
  const intakeVerify = run(['verify', ...stationArgs('intake')]);
  assert.equal(fieldVerify.totals.find(item => item.route === MAIN).retiredThrough, 3);
  assert.equal(intakeVerify.totals[0].retiredThrough, 3);
  run(['verify', ...stationArgs('intake'), '--head', intakeVerify.audit.head]);
  log.push({ stage: 'verified', fieldAuditEvents: fieldVerify.audit.events,
    intakeAuditEvents: intakeVerify.audit.events });

  return log;
}

function readEnvelope(file, sequence) {
  const bundle = JSON.parse(readFileSync(file, 'utf-8'));
  return bundle.items.find(item => item.header.sequence === sequence);
}

let result;
try {
  result = main();
} finally {
  rmSync(ROOT, { recursive: true, force: true });
}
process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
