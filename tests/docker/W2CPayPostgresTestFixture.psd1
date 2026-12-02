@{
  RootModule = 'W2CPayPostgresTestFixture.psm1'
  ModuleVersion = '1.1.0'
  GUID = 'a7b2ea5e-93dc-4cff-b969-eb55582524e5'
  Author = 'W2C Crypto Pay'
  Description = 'Disposable PostgreSQL 16 fixtures for W2CPay Docker-backed tests.'
  PowerShellVersion = '7.0'
  RequiredModules = @('./W2CPayDockerTestLifecycle.psd1')
  FunctionsToExport = @(
    'New-W2CTestInternalNetwork',
    'Build-W2CTestMigrationImage',
    'New-W2CTestPostgres',
    'Invoke-W2CTestMigration',
    'Assert-W2CTestSchemaVersion'
  )
  CmdletsToExport = @()
  VariablesToExport = @()
  AliasesToExport = @()
}
