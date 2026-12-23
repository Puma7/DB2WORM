USE [master];
IF SUSER_ID(N'{login}') IS NULL
    CREATE LOGIN [{login}] WITH PASSWORD = N'{password}';
ELSE
    ALTER LOGIN [{login}] WITH PASSWORD = N'{password}';
-- A restored database only knows the users of the main server. Without sysadmin the login
-- cannot open it, and DBCC CHECKDB fails.
ALTER SERVER ROLE [sysadmin] ADD MEMBER [{login}];
