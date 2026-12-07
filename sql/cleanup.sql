-- SOC Analyst Copilot: cleanup. Removes everything sql/setup.sql created.
-- SOC_DEMO_ROLE owns the database (see setup.sql), so it drops the database first.
USE ROLE SOC_DEMO_ROLE;
DROP DATABASE IF EXISTS SOC_COPILOT;   -- tables, views, semantic view, search service, agent
USE ROLE ACCOUNTADMIN;   -- the role used in Part A of setup.sql; change both if you used another
DROP WAREHOUSE IF EXISTS SOC_DEMO_WH;
DROP ROLE IF EXISTS SOC_DEMO_ROLE;
