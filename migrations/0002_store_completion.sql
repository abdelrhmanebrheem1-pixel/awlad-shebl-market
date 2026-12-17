ALTER TABLE orders ADD COLUMN notes TEXT DEFAULT '';
CREATE INDEX IF NOT EXISTS orders_phone ON orders(phone);
CREATE INDEX IF NOT EXISTS orders_created ON orders(created);
CREATE INDEX IF NOT EXISTS products_available ON products(available);
