# ===================================================================
# SOC Copilot Server Health Verification Script
# ===================================================================
# Purpose: Verify the full-stack SOC Copilot app is running.
#   - Frontend server running?
#   - Backend API reachable?
#   - HTTP status code
#   - First incident data (if present)
#   - Clear PASS/FAIL summary
# Compatible with Windows PowerShell 5.1 and PowerShell 7+.
# Exit code: 0 on success, non-zero on failure.
# ===================================================================

# --- Base URL for the local SOC Copilot server ---
$baseUrl = "http://localhost:3000"

# Track overall result. We set this to $false if any check fails.
$allPassed = $true

Write-Host ""
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "  SOC COPILOT: SERVER VERIFICATION SCRIPT" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "Target: $baseUrl"
Write-Host "PowerShell Version: $($PSVersionTable.PSVersion.ToString())"
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host ""

# --- Helper function to test connectivity to a URL ---
# Returns the Invoke-WebRequest response object on success, or $null on failure.
function Test-ServerUrl {
    param(
        [string]$Url,
        [string]$Label
    )
    try {
        # Invoke-WebRequest is available in PS 5.1 and 7+.
        # Use -UseBasicParsing for compatibility with PS 5.1.
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 10
        Write-Host "[OK] $Label -> HTTP $($response.StatusCode)" -ForegroundColor Green
        return $response
    }
    catch {
        Write-Host "[FAIL] $Label -> Unreachable" -ForegroundColor Red
        Write-Host "        Error: $($_.Exception.Message)" -ForegroundColor DarkRed
        return $null
    }
}

# ===================================================================
# 1) Check Frontend (root page) - should return HTTP 200
# ===================================================================
Write-Host "--- 1) Frontend Server ---" -ForegroundColor Yellow
$frontend = Test-ServerUrl -Url "$baseUrl/" -Label "Frontend"
if ($null -eq $frontend) {
    $allPassed = $false
}
Write-Host ""

# ===================================================================
# 2) Check Backend Health API - should return status 'ok'
# ===================================================================
Write-Host "--- 2) Backend API Health ---" -ForegroundColor Yellow
try {
    $healthResponse = Invoke-RestMethod -Uri "$baseUrl/api/health" -TimeoutSec 10
    Write-Host "[OK] Backend API reachable" -ForegroundColor Green
    Write-Host "        Status  : $($healthResponse.status)"
    Write-Host "        Env     : $($healthResponse.environment)"
    Write-Host "        Gemini  : $($healthResponse.gemini_connected)"
    Write-Host "        Grok    : $($healthResponse.grok_connected)"
    if ($healthResponse.status -ne "ok") {
        Write-Host "[FAIL] Health endpoint did not return 'ok'" -ForegroundColor Red
        $allPassed = $false
    }
}
catch {
    Write-Host "[FAIL] Backend API unreachable at $baseUrl/api/health" -ForegroundColor Red
    Write-Host "        Error: $($_.Exception.Message)" -ForegroundColor DarkRed
    $allPassed = $false
}
Write-Host ""

# ===================================================================
# 3) Check Incidents API and Display the First Incident
# ===================================================================
Write-Host "--- 3) Incidents API ---" -ForegroundColor Yellow
try {
    $incidents = Invoke-RestMethod -Uri "$baseUrl/api/incidents" -TimeoutSec 10
    Write-Host "[OK] Incidents API responded" -ForegroundColor Green

    # Normalize response into an array (works for single object or array).
    $incidentArray = @($incidents)

    if ($incidentArray.Count -eq 0) {
        Write-Host "        No incidents found in the system." -ForegroundColor Yellow
    }
    else {
        Write-Host "        Total incidents: $($incidentArray.Count)"
        $first = $incidentArray[0]

        Write-Host ""
        Write-Host "  --- First Incident ---" -ForegroundColor Cyan
        Write-Host "  ID           : $($first.id)"
        Write-Host "  Title        : $($first.title)"
        Write-Host "  Status       : $($first.status)"
        Write-Host "  Risk Score   : $($first.riskScore)/100"
        Write-Host "  Severity     : $($first.triageDetails.severity)"
        Write-Host "  Current Agent: $($first.currentAgent)"
        Write-Host "  IOCs         : $($first.iocs.Count) enriched indicator(s)"
        Write-Host "  MITRE Maps   : $($first.mitreMappings.Count) mapped technique(s)"
    }
}
catch {
    Write-Host "[FAIL] Incidents API unreachable at $baseUrl/api/incidents" -ForegroundColor Red
    Write-Host "        Error: $($_.Exception.Message)" -ForegroundColor DarkRed
    $allPassed = $false
}
Write-Host ""

# ===================================================================
# 4) Summary PASS / FAIL
# ===================================================================
Write-Host "--------------------------------------------------" -ForegroundColor Cyan
if ($allPassed) {
    Write-Host "OVERALL RESULT: PASS  (SOC Copilot is fully operational)" -ForegroundColor Green
    exit 0
}
else {
    Write-Host "OVERALL RESULT: FAIL  (One or more checks did not pass)" -ForegroundColor Red
    Write-Host ""
    Write-Host "Troubleshooting:"
    Write-Host "  - Run 'npm run dev' (or 'npx tsx server.ts') in the project root."
    Write-Host "  - Ensure nothing else is using port 3000."
    Write-Host "  - See start_server.mjs / server.ts for details."
    exit 1
}

