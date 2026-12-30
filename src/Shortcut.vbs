Option Explicit
Dim shell, fs, folder, target, linkName, shortcut, checkLink
Set shell = CreateObject("WScript.Shell")
Set fs = CreateObject("Scripting.FileSystemObject")
folder = fs.GetParentFolderName(fs.GetParentFolderName(WScript.ScriptFullName))
target = fs.BuildPath(folder, "V415\RdpControl.exe")
If Not fs.FileExists(target) Then WScript.Quit 1
linkName = fs.BuildPath(shell.SpecialFolders("Desktop"), ChrW(&H8FDC) & ChrW(&H7A0B) & ChrW(&H684C) & ChrW(&H9762) & ChrW(&H4E2D) & ChrW(&H7EE7) & ".lnk")
If fs.FileExists(linkName) Then
  Set checkLink = shell.CreateShortcut(linkName)
  Dim version, known
  known = LCase(checkLink.TargetPath) = LCase(fs.BuildPath(folder,"RdpControl.exe"))
  For Each version In Array("V3","V31","V32","V40","V41","V42","V43","V44","V45","V46","V47","V48","V49","V410","V411","V412","V413","V4131","V414","V415")
    If LCase(checkLink.TargetPath) = LCase(fs.BuildPath(folder,version & "\RdpControl.exe")) Then known = True
  Next
  If Not known Then WScript.Quit 2
End If
  Set shortcut = shell.CreateShortcut(linkName)
  shortcut.TargetPath = target
  shortcut.IconLocation = target & ",0"
  shortcut.WorkingDirectory = fs.BuildPath(folder,"V415")
  shortcut.Description = "Remote Desktop Relay"
  shortcut.Save
Set checkLink = shell.CreateShortcut(linkName)
If LCase(checkLink.TargetPath) <> LCase(target) Then WScript.Quit 3
WScript.Echo "Verified Desktop shortcut to " & target
