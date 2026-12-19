-- Replace the former hypermarket catalog with frozen seafood categories.
-- Keep existing non-seafood products in the database but hide them from the storefront.
UPDATE products SET available=0, category_id=NULL WHERE category_id IN (SELECT id FROM categories);
DELETE FROM categories;
INSERT INTO categories(name,sort,active) VALUES
('الأسماك الكاملة',1,1),
('فيليه وقطع السمك',2,1),
('الجمبري',3,1),
('السبيط والكاليماري',4,1),
('الكابوريا والاستاكوزا',5,1),
('مشكل السي فود',6,1),
('الأسماك المخلية',7,1),
('الأسماك المتبلة والجاهزة',8,1),
('سمك بانيه وأصابع السمك',9,1),
('بطارخ ومنتجات بحرية',10,1);
