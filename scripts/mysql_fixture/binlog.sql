CREATE DATABASE ledger;
USE ledger;
CREATE TABLE changes (id INT PRIMARY KEY, label VARCHAR(40), amount DECIMAL(8,2), note VARCHAR(40) NULL)
  ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
INSERT INTO changes VALUES (1,'Zażółć',12.50,NULL),(2,'remove',-4.25,'old');
UPDATE changes SET amount=17.75, note='paid' WHERE id=1;
DELETE FROM changes WHERE id=2;
