"""Local lab only. One trusted wallet owns the database and chooses its limit."""
from contextlib import closing
from pathlib import Path
import sqlite3
from depin import require


class Budget:
    def __init__(self, path):
        self.path = Path(path).absolute()

    def connect(self):
        db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True)
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('BEGIN IMMEDIATE')
        return db

    @classmethod
    def create(cls, path, genesis, buyer, agent, limit):
        require(type(limit) is int and 0 < limit < 2**63)
        item = cls(path)
        require(item.path.parent.stat().st_mode & 0o077 == 0)
        with item.path.open('xb'):
            pass
        item.path.chmod(0o600)
        with closing(item.connect()) as db:
            db.execute('CREATE TABLE grant_state(id INTEGER PRIMARY KEY CHECK(id=1), '
                       'gen BLOB, buyer BLOB, agent BLOB, remaining INTEGER, active INTEGER)')
            db.execute('CREATE TABLE held(job TEXT PRIMARY KEY, price INTEGER)')
            db.execute('INSERT INTO grant_state VALUES(1,?,?,?,?,1)',
                       (genesis, buyer.addr, agent.addr, limit))
            db.commit()
        return item

    def revoke(self):
        with closing(self.connect()) as db:
            db.execute('UPDATE grant_state SET active=0')
            db.commit()

    def hold(self, state, deal, agent):
        with closing(self.connect()) as db:
            result = db.execute('UPDATE grant_state SET remaining=remaining-? WHERE id=1 '
                                'AND gen=? AND buyer=? AND agent=? AND active=1 AND remaining>=?',
                                (deal.price, state.genesis, deal.buyer.addr, agent.addr, deal.price))
            require(result.rowcount == 1)
            require(db.execute('INSERT OR IGNORE INTO held VALUES(?,?)',
                               (deal.job, deal.price)).rowcount == 1)
            db.commit()
