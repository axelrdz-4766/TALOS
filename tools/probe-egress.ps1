# probe-egress.ps1 — caracteriza egress desde el target. uso: .\probe-egress.ps1 -Atacante <ATTACKER_IP>
param([Parameter(Mandatory=$true)][string]$Atacante)
"ICMP: " + (Test-Connection -ComputerName $Atacante -Count 2 -Quiet)
foreach ($p in 80,443,445,53,8000,8080) {
  $r = Test-NetConnection -ComputerName $Atacante -Port $p -InformationLevel Quiet -WarningAction SilentlyContinue
  "TCP/$p : $r"
}
"DNS externo: " + ((Resolve-DnsName github.com -ErrorAction SilentlyContinue | Select-Object -First 1).Name -ne $null)
"Drive redir (tsclient): " + (Test-Path \\tsclient\)
