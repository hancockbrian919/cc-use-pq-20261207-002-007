import { must } from '../input.js';
import { elapsed, forward } from './intervals.js';

// Extract the independently-derived envelope for a service level from a sealed estimate.
// Standard evidence can never stand in for the precision envelope.
export function levelBasis(estimateRow, wanted) {
  const envelope = JSON.parse(estimateRow.envelope);
  const body = envelope.body;
  if (wanted === 'precision') {
    const precision = body.precision;
    must(precision && precision.available, 410, 'PRECISION_LEVEL_UNAVAILABLE');
    return {
      envelope, digest: estimateRow.digest, sealed: estimateRow.sealed,
      expires: estimateRow.expires,
      low: precision.lower, high: precision.upper,
      maxWidth: precision.maxWidth, quorum: precision.quorum,
      evidence: precision.evidence
    };
  }
  return {
    envelope, digest: estimateRow.digest, sealed: estimateRow.sealed,
    expires: estimateRow.expires,
    low: estimateRow.low, high: estimateRow.high,
    maxWidth: body.maxWidth, quorum: body.quorum,
    evidence: body.evidence
  };
}

// A level stays live only while every source actually backing that level remains enabled.
// Disabling a precision-only source therefore never fences the standard level.
export function levelLive(db, basis) {
  const retired = basis.evidence
    .filter(source => db.one('SELECT disabled FROM endpoints WHERE id=?', source.station)?.disabled !== null)
    .map(source => source.station);
  return { live: retired.length === 0, retired };
}

export function liveLevelEstimate(db, id, wanted, at) {
  const row = db.one(`SELECT e.*,r.epoch FROM estimates e JOIN rounds r ON r.id=e.round
    WHERE e.round=?`, id);
  must(row, 404, 'ESTIMATE_UNKNOWN');
  must(row.epoch === db.epoch && at < row.expires, 410, 'ESTIMATE_EXPIRED');
  const basis = levelBasis(row, wanted);
  const { live, retired } = levelLive(db, basis);
  must(live, 410, 'ESTIMATE_SOURCE_RETIRED');
  return basis;
}

export function levelInterval(basis, at) {
  return forward({ lower: basis.low, upper: basis.high }, elapsed(basis.sealed, at));
}
