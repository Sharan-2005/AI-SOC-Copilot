!macro customInstall
  ; Check for Npcap driver presence (WinPcap compatible or Npcap native)
  IfFileExists "$SYSDIR\Npcap\wpcap.dll" npcap_found
  IfFileExists "$SYSDIR\wpcap.dll" npcap_found

  ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Services\npcap" "DisplayName"
  StrCmp $0 "" 0 npcap_found

  IfSilent npcap_done
  MessageBox MB_YESNO|MB_ICONINFORMATION "Npcap was not detected on this computer.$\r$\n$\r$\nNpcap (with WinPcap API-compatible Mode enabled) is required for live ICMP network packet capture. Without Npcap, Windows Event Log monitoring, local file monitoring, log uploads, and AI Copilot will still work.$\r$\n$\r$\nOpen the official Npcap download page (https://npcap.com/#download) now?" IDNO npcap_done
  ExecShell "open" "https://npcap.com/#download"
  Goto npcap_done

  npcap_found:
    DetailPrint "Npcap packet capture driver detected."
  npcap_done:
!macroend

!macro customUnInstall
  ; Ensure background backend and app processes are terminated cleanly
  nsExec::ExecToLog 'taskkill /F /IM "ai-soc-backend.exe" /T'
  nsExec::ExecToLog 'taskkill /F /IM "AI SOC Copilot.exe" /T'
  ; Remove any user-level startup entries if created
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "AI SOC Copilot"
!macroend
