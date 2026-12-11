# Run an OpenVAS "Full and fast" scan against all lab targets and export to fixtures.
# Prerequisites:
#   - Docker Desktop running
#   - openvas container healthy ("docker ps" shows "healthy")
#   - OpenVAS feed sync complete (first boot: 20-40 min; "docker logs openvas" quiets down)
#   - You have the OpenVAS admin password (default admin/admin on first boot)
#
# Run from PowerShell:
#   .\lab\run_openvas_scan.ps1

$ErrorActionPreference = "Stop"
$env:Path = "C:\Program Files\Docker\Docker\resources\bin;" + $env:Path
$fixtures = "C:\Users\bauer\OneDrive\Desktop\4690 project\fixtures"
$targets = "172.30.0.10,172.30.0.20,172.30.0.30"  # DVWA, Metasploitable, Ubuntu
$user = "admin"
$pass = "admin"

Write-Host "Creating target 'sentinelrank-lab' with hosts $targets"
$targetXml = @"
<create_target>
  <name>sentinelrank-lab-$(Get-Date -Format 'yyyyMMdd-HHmm')</name>
  <hosts>$targets</hosts>
  <port_list id="4a4717fe-57d2-11e1-9a26-406186ea4fc5"/>
</create_target>
"@
$targetResp = docker exec openvas gosu gvm gvm-cli --gmp-username $user --gmp-password $pass socket --xml $targetXml
$targetId = ([xml]$targetResp).create_target_response.id
Write-Host "target id: $targetId"

Write-Host "Creating task 'baseline Full and fast'"
$taskXml = @"
<create_task>
  <name>sentinelrank-baseline-$(Get-Date -Format 'yyyyMMdd-HHmm')</name>
  <config id="daba56c8-73ec-11df-a475-002264764cea"/>
  <target id="$targetId"/>
</create_task>
"@
$taskResp = docker exec openvas gosu gvm gvm-cli --gmp-username $user --gmp-password $pass socket --xml $taskXml
$taskId = ([xml]$taskResp).create_task_response.id
Write-Host "task id: $taskId"

Write-Host "Starting task; polling every 60s"
docker exec openvas gosu gvm gvm-cli --gmp-username $user --gmp-password $pass socket --xml "<start_task task_id='$taskId'/>" | Out-Null

while ($true) {
    Start-Sleep 60
    $r = docker exec openvas gosu gvm gvm-cli --gmp-username $user --gmp-password $pass socket --xml "<get_tasks task_id='$taskId'/>"
    $status = ([xml]$r).get_tasks_response.task.status
    $progress = ([xml]$r).get_tasks_response.task.progress
    Write-Host "status=$status progress=$progress"
    if ($status -eq "Done") { break }
    if ($status -eq "Stopped" -or $status -eq "Interrupted") { throw "task $status" }
}

Write-Host "Getting report"
$reportsResp = docker exec openvas gosu gvm gvm-cli --gmp-username $user --gmp-password $pass socket --xml "<get_reports task_id='$taskId' format_id='a994b278-1f62-11e1-96ac-406186ea4fc5' details='1'/>"
$outfile = Join-Path $fixtures "openvas_baseline.xml"
$reportsResp | Out-File -Encoding utf8 $outfile
Write-Host "wrote: $outfile"
