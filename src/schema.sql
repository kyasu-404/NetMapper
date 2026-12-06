CREATE TABLE scan_runs (
    id INTEGER PRIMARY KEY,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    status TEXT NOT NULL CHECK (status IN ('running', 'complete', 'cancelled')),
    target_count INTEGER NOT NULL,
    inputs TEXT NOT NULL,
    networks TEXT NOT NULL,
    warnings TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE target_results (
    scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    summary TEXT NOT NULL,
    staged_inventory TEXT,
    PRIMARY KEY (scan_id, ip)
) WITHOUT ROWID;

CREATE TABLE devices (
    scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    details TEXT NOT NULL,
    PRIMARY KEY (scan_id, id)
) WITHOUT ROWID;

CREATE TABLE device_identifiers (
    scan_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    identifier TEXT NOT NULL,
    PRIMARY KEY (scan_id, device_id, identifier),
    FOREIGN KEY (scan_id, device_id) REFERENCES devices(scan_id, id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE ip_addresses (
    scan_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    PRIMARY KEY (scan_id, device_id, ip),
    FOREIGN KEY (scan_id, device_id) REFERENCES devices(scan_id, id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE interfaces (
    scan_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    if_index INTEGER NOT NULL,
    details TEXT NOT NULL,
    PRIMARY KEY (scan_id, device_id, if_index),
    FOREIGN KEY (scan_id, device_id) REFERENCES devices(scan_id, id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE vlans (
    scan_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    vlan_id INTEGER NOT NULL,
    details TEXT NOT NULL,
    PRIMARY KEY (scan_id, device_id, vlan_id),
    FOREIGN KEY (scan_id, device_id) REFERENCES devices(scan_id, id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE observations (
    scan_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    source TEXT NOT NULL,
    details TEXT NOT NULL,
    PRIMARY KEY (scan_id, device_id, ordinal),
    FOREIGN KEY (scan_id, device_id) REFERENCES devices(scan_id, id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE VIEW lldp_neighbors AS SELECT * FROM observations WHERE source = 'lldp';
CREATE VIEW mac_observations AS SELECT * FROM observations WHERE source = 'fdb';

CREATE TABLE raw_observations (
    scan_id INTEGER NOT NULL,
    ip TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    details TEXT NOT NULL,
    PRIMARY KEY (scan_id, ip, ordinal),
    FOREIGN KEY (scan_id, ip) REFERENCES target_results(scan_id, ip) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE topology_edges (
    scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    edge_key TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    details TEXT NOT NULL,
    PRIMARY KEY (scan_id, edge_key)
) WITHOUT ROWID;
CREATE INDEX topology_history ON topology_edges(edge_key, scan_id, first_seen);
CREATE INDEX device_history ON devices(id, scan_id DESC);

CREATE TABLE networks (
    scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    details TEXT NOT NULL,
    PRIMARY KEY (scan_id, id)
) WITHOUT ROWID;

CREATE TABLE manual_annotations (
    device_id TEXT PRIMARY KEY,
    label TEXT,
    kind TEXT,
    notes TEXT
) WITHOUT ROWID;

CREATE TABLE manual_links (
    a TEXT NOT NULL,
    b TEXT NOT NULL,
    observed_at INTEGER NOT NULL,
    notes TEXT,
    PRIMARY KEY (a, b)
) WITHOUT ROWID;
