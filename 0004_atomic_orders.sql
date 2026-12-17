-- Guards are inserted and removed inside one D1 batch transaction.
-- A failed CHECK aborts the batch, rolling back inventory and coupon changes.
CREATE TABLE IF NOT EXISTS order_guards (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ok INTEGER NOT NULL CHECK(ok = 1)
);
