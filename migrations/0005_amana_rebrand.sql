-- Rebrand the store and replace the old seafood catalog with butcher and market sections.
-- Keep historical orders, admins, sessions, discounts, banners and uploaded images intact.
DELETE FROM products;
DELETE FROM categories;

INSERT INTO categories(name,sort,active) VALUES
('الجزارة - لحوم بلدي',1,1),
('الجزارة - لحوم مفرومة',2,1),
('الجزارة - كبدة وممبار',3,1),
('الجزارة - سجق وحواوشي',4,1),
('الجزارة - دواجن',5,1),
('الماركت - بقالة ومواد غذائية',6,1),
('الماركت - ألبان وجبن',7,1),
('الماركت - مشروبات',8,1),
('الماركت - منظفات',9,1),
('الماركت - سناكس وحلويات',10,1),
('الماركت - مجمدات',11,1),
('الماركت - مستلزمات منزلية',12,1);

INSERT INTO settings(k,v) VALUES
('store_name','جزارة وماركت الأمانة'),
('about_text','نوفر لك لحوماً طازجة ومنتجات ماركت مختارة بعناية، بجودة تثق بها وخدمة تليق بك.')
ON CONFLICT(k) DO UPDATE SET v=excluded.v;
