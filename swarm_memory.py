"""Campaign-scoped encrypted records with a rebuildable LanceDB vector index."""
from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path

from secure_store import SecureVault
from workflow_catalog import _vector


class SharedAgentMemory:
    def __init__(self, data_dir: Path, campaign: str):
        import lancedb
        self.scope = hashlib.sha256(campaign.encode()).hexdigest()
        self.prefix = f'swarm/{self.scope}/'
        self.vault = SecureVault(Path(data_dir) / 'daybreak-vault.sqlite3')
        self.lock = threading.RLock()
        self.cells = {}
        path = Path(data_dir) / 'swarm-vectors' / self.scope
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.database = lancedb.connect(str(path))
        self.table = None
        # Reconstruct from authoritative encrypted records after an interrupted write.
        rows = []
        for key in self.vault.list_keys(self.prefix):
            record = json.loads(self.vault.get(key))
            self.cells[record['id']] = record['cell']
            rows.append({'id': record['id'], 'vector': _vector(record['summary'])})
        if rows:
            self.table = self.database.create_table('memory', data=rows, mode='overwrite')
        elif self.database.table_exists(['memory']):
            self.database.drop_table('memory')

    def publish(self, identity: str, summary: str, *, cell: int, role: str):
        if not isinstance(summary, str) or not summary.strip() or len(summary) > 6000:
            raise ValueError('Shared memory summary must contain 1 through 6000 characters.')
        opaque_id = hashlib.sha256(identity.encode()).hexdigest()
        record = {'id': opaque_id, 'summary': summary, 'cell': int(cell),
                  'role': str(role)[:80], 'state': 'unverified'}
        row = {'id': opaque_id, 'vector': _vector(summary)}
        with self.lock:
            self.vault.put(self.prefix + opaque_id, json.dumps(record).encode())
            self.cells[opaque_id] = int(cell)
            if self.table is None:
                self.table = self.database.create_table('memory', data=[row])
            else:
                self.table.merge_insert('id').when_matched_update_all().when_not_matched_insert_all().execute([row])

    def retrieve(self, query: str, *, cell: int, limit: int = 4):
        if not 1 <= limit <= 8:
            raise ValueError('Shared memory retrieval limit must be 1 through 8.')
        with self.lock:
            if self.table is None:
                return []
            search = self.table.search(_vector(query[:12000]))
            cross_cell = [identity for identity, owner in self.cells.items() if owner != cell]
            if cross_cell:
                # All identities are generated SHA-256 hex strings, never caller SQL.
                search = search.where('id IN (' + ','.join("'" + i + "'" for i in cross_cell) + ')')
            rows = search.limit(limit * 4).to_list()
            records = []
            for row in rows:
                raw = self.vault.get(self.prefix + row['id'])
                if raw:
                    record = json.loads(raw)
                    record['distance'] = float(row.get('_distance', 2.0))
                    records.append(record)
            # Prefer other cells and distinct reviewer roles to reduce feedback loops.
            records.sort(key=lambda r: (r['cell'] == cell, r['distance'], r['id']))
            chosen, roles = [], set()
            for record in records:
                if record['role'] not in roles:
                    chosen.append(record)
                    roles.add(record['role'])
                if len(chosen) == limit:
                    break
            if len(chosen) < limit:
                ids = {r['id'] for r in chosen}
                chosen.extend(r for r in records if r['id'] not in ids)
            return chosen[:limit]
