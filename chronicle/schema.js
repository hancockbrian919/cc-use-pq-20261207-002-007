export const schema = `
CREATE TABLE meta(name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE staff(
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK(role IN ('admin','operator','reviewer','auditor')),
  token TEXT UNIQUE NOT NULL,
  revoked INTEGER
) STRICT;
CREATE TABLE endpoints(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('station','terminal')),
  domain TEXT,
  public_key TEXT UNIQUE NOT NULL,
  token TEXT UNIQUE NOT NULL,
  enrolled INTEGER NOT NULL,
  disabled INTEGER,
  max_error INTEGER,
  precision_qualified INTEGER,
  qualified_at INTEGER,
  standard_eligible INTEGER NOT NULL DEFAULT 1
) STRICT;
CREATE TABLE epochs(
  id INTEGER PRIMARY KEY,
  started_at INTEGER NOT NULL
) STRICT;
CREATE TABLE rounds(
  id TEXT PRIMARY KEY,
  epoch INTEGER NOT NULL REFERENCES epochs(id),
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  quorum INTEGER NOT NULL,
  max_rtt INTEGER NOT NULL,
  max_width INTEGER NOT NULL,
  precision_quorum INTEGER,
  precision_width INTEGER,
  state TEXT NOT NULL CHECK(state IN ('collecting','sealed','rejected'))
) STRICT;
CREATE TABLE challenges(
  round TEXT NOT NULL REFERENCES rounds(id),
  station TEXT NOT NULL REFERENCES endpoints(id),
  domain TEXT NOT NULL,
  challenge TEXT NOT NULL UNIQUE,
  sent INTEGER NOT NULL,
  PRIMARY KEY(round, station),
  UNIQUE(round,domain)
) STRICT;
CREATE TABLE readings(
  challenge TEXT PRIMARY KEY REFERENCES challenges(challenge),
  signed_body TEXT NOT NULL,
  signature TEXT NOT NULL,
  digest TEXT UNIQUE NOT NULL,
  received INTEGER NOT NULL,
  low INTEGER NOT NULL,
  high INTEGER NOT NULL
) STRICT;
CREATE TABLE estimates(
  round TEXT PRIMARY KEY REFERENCES rounds(id),
  envelope TEXT NOT NULL,
  digest TEXT UNIQUE NOT NULL,
  low INTEGER NOT NULL,
  high INTEGER NOT NULL,
  precision_low INTEGER,
  precision_high INTEGER,
  sealed INTEGER NOT NULL,
  expires INTEGER NOT NULL
) STRICT;
CREATE TABLE time_proofs(
  id TEXT PRIMARY KEY,
  round TEXT NOT NULL REFERENCES estimates(round),
  terminal TEXT NOT NULL REFERENCES endpoints(id),
  nonce TEXT UNIQUE NOT NULL,
  envelope TEXT NOT NULL,
  level TEXT NOT NULL CHECK(level IN ('standard','precision')),
  downgraded INTEGER NOT NULL DEFAULT 0,
  issued INTEGER NOT NULL,
  expires INTEGER NOT NULL
) STRICT;
CREATE TABLE exercises(
  id TEXT PRIMARY KEY,
  terminal TEXT NOT NULL REFERENCES endpoints(id),
  service TEXT NOT NULL,
  starts INTEGER NOT NULL,
  ends INTEGER NOT NULL,
  level TEXT NOT NULL DEFAULT 'standard' CHECK(level IN ('standard','precision')),
  author TEXT NOT NULL REFERENCES staff(id),
  approved_by TEXT REFERENCES staff(id),
  revoked_by TEXT REFERENCES staff(id),
  created INTEGER NOT NULL,
  CHECK(ends>starts)
) STRICT;
CREATE TABLE accesses(
  exercise TEXT NOT NULL REFERENCES exercises(id),
  request TEXT NOT NULL,
  proof TEXT NOT NULL UNIQUE REFERENCES time_proofs(id),
  response TEXT NOT NULL,
  certificate TEXT NOT NULL,
  PRIMARY KEY(exercise,request)
) STRICT;
CREATE TABLE ledger(
  seq INTEGER PRIMARY KEY,
  epoch INTEGER NOT NULL REFERENCES epochs(id),
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  kind TEXT NOT NULL,
  target TEXT NOT NULL,
  data TEXT NOT NULL,
  previous TEXT NOT NULL,
  mac TEXT NOT NULL UNIQUE
) STRICT;
PRAGMA user_version=2;
`;
