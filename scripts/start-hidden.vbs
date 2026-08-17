' start-hidden.vbs - hidden autostart launcher for the ua-knowledge-sync API.
'
' Launches `node D:\ua-knowledge-sync\dist\server.js` with no console window
' (windowStyle 0), the runtime environment below, and stdout/stderr appended
' to the logs in D:\ua-knowledge-sync\runtime\.
'
' ISOLATION BOUNDARY: this launcher starts ONLY the knowledge API service on
' 127.0.0.1:8790. The DeepSeek Harness stack (its gateway/web ports, cloudflared
' tunnels, remote-gateway processes and config) is never touched here.
'
' No secrets: the device token is never set, stored, logged or passed on a
' command line. The vault path below is a path, not a credential.

Option Explicit

' windowStyle 0: launch the child without any console window (hidden).
Const WINDOW_HIDDEN = 0

Dim shell
Set shell = CreateObject("WScript.Shell")

' --- runtime environment inherited by the child node process ----------------
Dim env
Set env = shell.Environment("Process")
env.Item("UA_VAULT_ROOT") = "D:\个人知识库"
env.Item("UA_TOKEN_STORE") = "D:\ua-knowledge-sync\runtime\devices.json"
env.Item("UA_BIND_HOST") = "127.0.0.1"
env.Item("UA_PORT") = "8790"

' --- ensure the runtime directory exists for server log redirection ---------
Dim fso
Set fso = CreateObject("Scripting.FileSystemObject")
If Not fso.FolderExists("D:\ua-knowledge-sync\runtime") Then
    Call fso.CreateFolder("D:\ua-knowledge-sync\runtime")
End If

' --- launch the API hidden; working directory D:\ua-knowledge-sync ----------
' stdout/stderr are redirected (append) inside cmd; no command-line argument
' ever carries a token or other secret.
Dim command
command = "cmd.exe /c ""cd /d D:\ua-knowledge-sync && node D:\ua-knowledge-sync\dist\server.js >> D:\ua-knowledge-sync\runtime\server.out.log 2>> D:\ua-knowledge-sync\runtime\server.err.log"""
shell.CurrentDirectory = "D:\ua-knowledge-sync"
Call shell.Run(command, WINDOW_HIDDEN, False)