import { sign, verify } from 'node:crypto';
import {
  binary, boundedTime, choose, digest, digestId, int, list, requireThat, serialize, shape,
} from '../contract/value.js';

const PROPOSAL_DOMAIN = 'visit-exchange.retirement-proposal.v1';
const ATTESTATION_DOMAIN = 'visit-exchange.retirement-attestation.v1';
export const POSITION_LIMIT = 128;

const PROPOSAL_FIELDS = [
  'version', 'directory', 'route', 'sender', 'receiver', 'initiator',
  'from', 'through', 'anchor', 'positions', 'proposedAt',
];
const POSITION_FIELDS = ['sequence', 'envelope'];
const ATTESTATION_FIELDS = [
  'version', 'directory', 'route', 'sender', 'receiver', 'initiator', 'attester',
  'from', 'through', 'anchor', 'proposal', 'proposedAt', 'attestedAt',
];

function proposalBytes(body) {
  return Buffer.from(serialize([PROPOSAL_DOMAIN, body]));
}

function attestationBytes(body) {
  return Buffer.from(serialize([ATTESTATION_DOMAIN, body]));
}

function endpoint(route, station, label) {
  requireThat(station === route.sender || station === route.receiver, 'retirement-endpoint',
    `${label} is not an endpoint of the retired route`);
  return station;
}

function localRoute(context, name) {
  const route = context.trusted.routes.get(name);
  requireThat(route && (route.sender === context.local.name || route.receiver === context.local.name),
    'route-endpoint', 'Retirement document does not belong to this station');
  return route;
}

function checkPositions(raw, from, through) {
  const positions = list(raw, 'retirement positions', 1, POSITION_LIMIT);
  requireThat(positions.length === through - from, 'retirement-interval',
    'Retirement positions do not cover the declared interval');
  positions.forEach((row, index) => {
    shape(row, POSITION_FIELDS, 'retirement position');
    int(row.sequence, 'retirement sequence', 1);
    digestId(row.envelope, 'retired envelope digest');
    requireThat(row.sequence === from + index + 1, 'retirement-interval',
      'Retirement positions are not contiguous');
  });
  return positions;
}

function proposalBody(context, route, raw) {
  shape(raw, PROPOSAL_FIELDS, 'retirement proposal body');
  choose(raw.version, [1], 'retirement proposal version');
  requireThat(raw.directory === context.trusted.checksum, 'directory-binding',
    'Retirement proposal uses a different directory');
  requireThat(raw.sender === route.sender && raw.receiver === route.receiver,
    'retirement-endpoint', 'Retirement proposal endpoints do not match the route');
  endpoint(route, raw.initiator, 'retirement initiator');
  int(raw.from, 'retirement start', 0);
  int(raw.through, 'retirement end', 1);
  requireThat(raw.through > raw.from, 'retirement-interval', 'Retirement interval is empty');
  digestId(raw.anchor, 'retirement anchor');
  const positions = checkPositions(raw.positions, raw.from, raw.through);
  requireThat(raw.anchor === positions.at(-1).envelope, 'retirement-anchor',
    'Retirement anchor is not the digest of the last retired position');
  boundedTime(raw.proposedAt, 'retirement proposal time');
  return raw;
}

export function makeProposal(context, route, details) {
  const body = proposalBody(context, route, {
    version: 1, directory: context.trusted.checksum, route: route.name,
    sender: route.sender, receiver: route.receiver, initiator: context.local.name, ...details,
  });
  const signature = sign(null, proposalBytes(body), context.local.key).toString('base64url');
  const document = { body, signature };
  return { document, fingerprint: digest(document) };
}

export function authenticateProposal(context, raw) {
  shape(raw, ['body', 'signature'], 'retirement proposal');
  const route = localRoute(context, raw.body.route);
  const body = proposalBody(context, route, raw.body);
  const signer = context.trusted.peers.get(body.initiator);
  const { signature, ...signed } = raw;
  requireThat(verify(null, proposalBytes(signed.body), signer.key,
    binary(signature, 64, 'retirement signature')), 'invalid-retirement-signature',
    'Retirement proposal signature is not valid for its declared initiator');
  return { body, document: raw, route, fingerprint: digest(raw) };
}

function readBundleEnvelope(context, raw, kind) {
  shape(raw, ['version', 'network', 'kind', 'items'], 'retirement transfer bundle');
  choose(raw.version, [1], 'transfer version');
  choose(raw.kind, [kind], 'retirement transfer type');
  requireThat(raw.network === context.trusted.document.network, 'bundle-network',
    'Retirement bundle belongs to another network');
  const items = list(raw.items, 'retirement transfer items', 1, 1);
  return items[0];
}

export function readProposal(context, raw) {
  return authenticateProposal(context, readBundleEnvelope(context, raw, 'retirement-proposal'));
}

function attestationBody(context, route, raw) {
  shape(raw, ATTESTATION_FIELDS, 'retirement attestation body');
  choose(raw.version, [1], 'retirement attestation version');
  requireThat(raw.directory === context.trusted.checksum, 'directory-binding',
    'Retirement attestation uses a different directory');
  requireThat(raw.sender === route.sender && raw.receiver === route.receiver,
    'retirement-endpoint', 'Retirement attestation endpoints do not match the route');
  endpoint(route, raw.initiator, 'retirement initiator');
  endpoint(route, raw.attester, 'retirement attester');
  requireThat(raw.attester !== raw.initiator, 'retirement-role',
    'A retirement must be attested by the opposite endpoint');
  int(raw.from, 'attested retirement start', 0);
  int(raw.through, 'attested retirement end', 1);
  requireThat(raw.through > raw.from, 'retirement-interval', 'Attested retirement interval is empty');
  digestId(raw.anchor, 'attested retirement anchor');
  digestId(raw.proposal, 'attested proposal digest');
  boundedTime(raw.proposedAt, 'proposed at');
  boundedTime(raw.attestedAt, 'attested at');
  requireThat(raw.attestedAt >= raw.proposedAt, 'retirement-time',
    'Attestation is older than the proposal it answers');
  return raw;
}

export function makeAttestation(context, route, proposal, proposalFingerprint, now) {
  const body = attestationBody(context, route, {
    version: 1, directory: context.trusted.checksum, route: route.name,
    sender: route.sender, receiver: route.receiver,
    initiator: proposal.initiator, attester: context.local.name,
    from: proposal.from, through: proposal.through, anchor: proposal.anchor,
    proposal: proposalFingerprint, proposedAt: proposal.proposedAt, attestedAt: now,
  });
  const signature = sign(null, attestationBytes(body), context.local.key).toString('base64url');
  const document = { body, signature };
  return { document, fingerprint: digest(document) };
}

export function authenticateAttestation(context, raw, expectedProposal = null) {
  shape(raw, ['body', 'signature'], 'retirement attestation');
  const route = localRoute(context, raw.body.route);
  const body = attestationBody(context, route, raw.body);
  const attester = context.trusted.peers.get(body.attester);
  const { signature, ...signed } = raw;
  requireThat(verify(null, attestationBytes(signed.body), attester.key,
    binary(signature, 64, 'retirement signature')), 'invalid-retirement-signature',
    'Retirement attestation signature is not valid for its declared attester');
  if (expectedProposal) {
    requireThat(body.proposal === expectedProposal.fingerprint && body.route === expectedProposal.route.name &&
      body.initiator === expectedProposal.body.initiator && body.from === expectedProposal.body.from &&
      body.through === expectedProposal.body.through && body.anchor === expectedProposal.body.anchor,
      'retirement-binding', 'Attestation does not answer the supplied proposal');
  }
  return { body, document: raw, route, fingerprint: digest(raw) };
}

export function readAttestation(context, raw) {
  const wrapper = readBundleEnvelope(context, raw, 'retirement-attestation');
  shape(wrapper, ['proposal', 'attestation'], 'retirement attestation item');
  const proposal = authenticateProposal(context, wrapper.proposal);
  const attestation = authenticateAttestation(context, wrapper.attestation, proposal);
  return { proposal, attestation };
}
