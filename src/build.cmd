@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "FX=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319"
if exist "%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" set "FX=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319"
set "FLAGS=/resource:Languages.tsv,Languages.tsv /nologo /codepage:65001 /optimize+ /lib:%FX%\WPF /r:WindowsBase.dll,PresentationCore.dll,PresentationFramework.dll,System.Xaml.dll,System.Security.dll,System.Management.dll,System.Xml.Linq.dll,System.ServiceProcess.dll"
if /i "%~1"=="core" (
  "%FX%\csc.exe" %FLAGS% /target:library /out:core.dll Language.cs LocalGateway.cs LanInterface.cs Session.cs WakePlan.cs Users.cs VirtualPower.cs || goto failed
  del core.dll
  goto done
)
if not exist "..\V414" mkdir "..\V414"
set "FILES=/resource:Desk.xaml,Desk.xaml /resource:Users.xaml,Users.xaml /resource:Devices.xaml,Devices.xaml Language.cs DeviceManager.cs LocalGateway.cs LanInterface.cs Session.cs WakePlan.cs Users.cs VirtualPower.cs SavedLogin.cs Manager.cs ServiceHost.cs ServicePanel.cs App.cs"
set "GUI=/target:winexe /win32manifest:app.manifest /win32icon:Desk.ico"
"%FX%\csc.exe" %FLAGS% %GUI% /out:..\V414\RdpControl.exe %FILES% || goto failed
"%FX%\csc.exe" %FLAGS% %GUI% /define:RELAY /out:..\V414\RdpRelay.exe %FILES% || goto failed
if /i "%~1"=="test" (
 "%FX%\csc.exe" %FLAGS% /define:CHECKS /target:exe /main:Checks /out:Checks.exe %FILES% Checks.cs || goto failed
 Checks.exe || goto failed
 del Checks.exe
)
:done
popd
exit /b 0
:failed
popd
exit /b 1
