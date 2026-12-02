@{
  RootModule = 'W2CPayDockerTestLifecycle.psm1'
  ModuleVersion = '1.0.0'
  GUID = '65548a54-e19e-4d7a-baea-b712009ec20c'
  Author = 'W2C Crypto Pay'
  Description = 'Exact-label lifecycle helpers for disposable W2CPay Docker test resources.'
  PowerShellVersion = '7.0'
  FunctionsToExport = @(
    'New-W2CTestRun',
    'Invoke-W2CDocker',
    'Remove-W2CTestRunResources',
    'Assert-NoW2CTestRunResidue',
    'Remove-W2CStaleTestResources',
    'New-W2CPayDockerTestRun',
    'Get-W2CPayDockerTestLabelArguments',
    'New-W2CPayDockerTestResourceName',
    'Invoke-W2CPayDockerCommand',
    'Get-W2CPayDockerTestResources',
    'Invoke-W2CPayDockerTestCleanup',
    'Assert-W2CPayDockerTestNoResidue',
    'Invoke-W2CPayDockerTestScope'
  )
  CmdletsToExport = @()
  VariablesToExport = @()
  AliasesToExport = @()
}
