# Generates RANDOM, per-session development credentials for AegisGate (nothing secret is committed).
# Usage (dot-source so the variables land in your current shell):
#     . ./scripts/dev-env.ps1
#     dotnet run --project src/AegisGate.Gateway

function New-RandomSecret([int]$bytes = 24) {
    $buffer = New-Object byte[] $bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($buffer)
    return ([System.BitConverter]::ToString($buffer) -replace '-', '').ToLowerInvariant()
}

$clients = @(
    @{ Id = 'svc-billing';   Scopes = @('api:access', 'records:read') },
    @{ Id = 'svc-soc-admin'; Scopes = @('api:access', 'records:read', 'admin:write', 'security:audit') },
    @{ Id = 'svc-readonly';  Scopes = @('api:access') }
)

for ($i = 0; $i -lt $clients.Count; $i++) {
    $secret = New-RandomSecret
    Set-Item -Path "Env:AegisGate__Clients__${i}__ClientId" -Value $clients[$i].Id
    Set-Item -Path "Env:AegisGate__Clients__${i}__Secret" -Value $secret
    for ($s = 0; $s -lt $clients[$i].Scopes.Count; $s++) {
        Set-Item -Path "Env:AegisGate__Clients__${i}__Scopes__${s}" -Value $clients[$i].Scopes[$s]
    }
    # Convenience variables for scripts/demo_client.py
    Set-Item -Path "Env:AEGIS_SECRET_$($clients[$i].Id.ToUpper().Replace('-', '_'))" -Value $secret
}

$dashboardKey = New-RandomSecret
$env:AegisGate__DashboardApiKey = $dashboardKey
$env:AEGIS_DASHBOARD_KEY = $dashboardKey   # read by web/vite.config.ts to authenticate the dashboard proxy
$env:ASPNETCORE_ENVIRONMENT = 'Development'

Write-Host 'AegisGate development credentials generated for this shell session only.'
Write-Host 'Clients: svc-billing, svc-soc-admin, svc-readonly | Dashboard key exported as AEGIS_DASHBOARD_KEY'
