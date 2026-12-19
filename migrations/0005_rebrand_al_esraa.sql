INSERT INTO settings(k,v) VALUES('store_name','الاسراء للأسماك المجمدة') ON CONFLICT(k) DO UPDATE SET v=excluded.v;
INSERT INTO settings(k,v) VALUES('about_text','نقدم لك تشكيلة مميزة من الأسماك والمأكولات البحرية المجمدة بعناية، مع سهولة الطلب والتوصيل.') ON CONFLICT(k) DO UPDATE SET v=excluded.v;
