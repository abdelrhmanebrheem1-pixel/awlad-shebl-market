ALTER TABLE products ADD COLUMN sales_type TEXT NOT NULL DEFAULT 'retail' CHECK (sales_type IN ('retail','wholesale'));
INSERT INTO settings(k,v) VALUES('store_name','هايبر أولاد يوسف') ON CONFLICT(k) DO UPDATE SET v=excluded.v;
