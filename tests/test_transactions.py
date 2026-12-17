#!/usr/bin/env python3
"""SQLite regression checks for D1 migration and transaction invariants."""
import glob, json, pathlib, sqlite3, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

def database():
    conn = sqlite3.connect(":memory:")
    for migration in sorted(glob.glob(str(ROOT / "migrations" / "*.sql"))):
        conn.executescript(pathlib.Path(migration).read_text(encoding="utf-8"))
    return conn

class OrderTransactionTests(unittest.TestCase):
    def setUp(self):
        self.db = database()
        self.db.execute("INSERT INTO products(name,price,stock,unit) VALUES('بهارات',100,10,'kg')")
        self.db.execute("INSERT INTO products(name,price,stock,unit) VALUES('أرز',50,2,'kg')")
        self.db.execute("INSERT INTO discounts(code,type,value,max_uses,uses,active) VALUES('SAVE','percentage',10,1,0,1)")
        self.db.commit()

    def order_batch(self, quantities, use_coupon=True):
        ids = list(quantities)
        try:
            self.db.execute("BEGIN")
            if use_coupon:
                self.db.execute("UPDATE discounts SET uses=uses+1 WHERE id=1 AND active=1 AND (max_uses=0 OR uses<max_uses)")
                self.db.execute("INSERT INTO order_guards(ok) VALUES(CASE WHEN changes()=1 THEN 1 ELSE 0 END)")
            cases = " ".join("WHEN ? THEN ?" for _ in ids)
            marks = ",".join("?" for _ in ids)
            case_args = sum(([i, quantities[i]] for i in ids), [])
            sql = f"UPDATE products SET stock=stock-CASE id {cases} ELSE 0 END WHERE id IN ({marks}) AND CASE id {' '.join('WHEN ? THEN stock>=?' for _ in ids)} ELSE 0 END"
            args = case_args + ids + sum(([i, quantities[i]] for i in ids), [])
            self.db.execute(sql, args)
            self.db.execute("INSERT INTO order_guards(ok) VALUES(CASE WHEN changes()=? THEN 1 ELSE 0 END)", (len(ids),))
            self.db.execute("INSERT INTO orders(code,name,phone,address,items,subtotal,shipping,total) VALUES('TEST','عميل','01000000000','عنوان','[]',100,0,100)")
            self.db.execute("DELETE FROM order_guards")
            self.db.commit()
            return True
        except sqlite3.IntegrityError:
            self.db.rollback()
            return False

    def test_success_decrements_stock_and_uses_coupon(self):
        self.assertTrue(self.order_batch({1: 2, 2: 1}))
        self.assertEqual(self.db.execute("SELECT stock FROM products WHERE id=1").fetchone()[0], 8)
        self.assertEqual(self.db.execute("SELECT uses FROM discounts WHERE id=1").fetchone()[0], 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM orders").fetchone()[0], 1)

    def test_any_stock_shortage_rolls_back_everything(self):
        self.assertFalse(self.order_batch({1: 2, 2: 3}))
        self.assertEqual(self.db.execute("SELECT stock FROM products WHERE id=1").fetchone()[0], 10)
        self.assertEqual(self.db.execute("SELECT uses FROM discounts WHERE id=1").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM orders").fetchone()[0], 0)

    def test_exhausted_coupon_rolls_back(self):
        self.db.execute("UPDATE discounts SET uses=1 WHERE id=1")
        self.db.commit()
        self.assertFalse(self.order_batch({1: 1}))
        self.assertEqual(self.db.execute("SELECT stock FROM products WHERE id=1").fetchone()[0], 10)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM orders").fetchone()[0], 0)

    def test_cancel_restores_stock_only_once(self):
        self.db.execute("UPDATE products SET stock=8 WHERE id=1")
        self.db.execute("INSERT INTO orders(code,name,phone,address,items,subtotal,shipping,total,status) VALUES('CANCEL','عميل','01000000000','عنوان',?,200,0,200,'new')",
                        (json.dumps([{"id":1,"qty":2}], ensure_ascii=False),))
        self.db.commit()
        self.db.execute("BEGIN")
        self.db.execute("UPDATE orders SET status='cancelled' WHERE id=1 AND status!='cancelled'")
        self.db.execute("INSERT INTO order_guards(ok) VALUES(CASE WHEN changes()=1 THEN 1 ELSE 0 END)")
        self.db.execute("UPDATE products SET stock=stock+2 WHERE id=1")
        self.db.execute("DELETE FROM order_guards")
        self.db.commit()
        self.assertEqual(self.db.execute("SELECT stock FROM products WHERE id=1").fetchone()[0], 10)
        self.db.execute("BEGIN")
        try:
            self.db.execute("UPDATE orders SET status='cancelled' WHERE id=1 AND status!='cancelled'")
            self.db.execute("INSERT INTO order_guards(ok) VALUES(CASE WHEN changes()=1 THEN 1 ELSE 0 END)")
            self.db.execute("UPDATE products SET stock=stock+2 WHERE id=1")
            self.db.commit()
        except sqlite3.IntegrityError:
            self.db.rollback()
        self.assertEqual(self.db.execute("SELECT stock FROM products WHERE id=1").fetchone()[0], 10)

if __name__ == "__main__":
    unittest.main(verbosity=2)
