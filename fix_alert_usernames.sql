-- Fix trailing spaces in alert usernames
USE cybercare;

-- Update dr_priya with trailing space
UPDATE alerts SET username = 'dr_priya' WHERE username = 'dr_priya ';

-- Update dr_venkatesh with trailing space
UPDATE alerts SET username = 'dr_venkatesh' WHERE username = 'dr_venkatesh ';

-- Check results
SELECT DISTINCT username, COUNT(*) as count FROM alerts GROUP BY username;
