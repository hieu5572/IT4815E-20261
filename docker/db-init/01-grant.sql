-- DVWA setup.php drops and recreates the schema on every reset.
GRANT ALL PRIVILEGES ON `dvwa`.* TO 'dvwa'@'%';
FLUSH PRIVILEGES;
