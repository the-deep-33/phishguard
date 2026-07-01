# PhishGuard Test Dataset Downloader (Windows PowerShell)
$ErrorActionPreference = "Continue"

$DOWNLOAD_DIR = "phishing_test_emails"
New-Item -ItemType Directory -Force -Path $DOWNLOAD_DIR | Out-Null
Set-Location $DOWNLOAD_DIR

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "PhishGuard Dataset Downloader" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "[1/1] Downloading Nazri Phishing Corpus..." -ForegroundColor Yellow
Write-Host "Source: https://monkey.org/~jose/phishing/"
Write-Host ""

New-Item -ItemType Directory -Force -Path "nazri_corpus" | Out-Null

$files = @(
    "https://monkey.org/~jose/phishing/phishing1.mbox",
    "https://monkey.org/~jose/phishing/phishing2.mbox",
    "https://monkey.org/~jose/phishing/phishing3.mbox"
)

$success_count = 0

foreach ($url in $files) {
    $filename = Split-Path $url -Leaf
    $output = "nazri_corpus\$filename"
    
    try {
        Write-Host "  Downloading $filename..." -NoNewline
        Invoke-WebRequest -Uri $url -OutFile $output -UseBasicParsing -ErrorAction Stop
        Write-Host " OK" -ForegroundColor Green
        $success_count++
    }
    catch {
        Write-Host " FAILED" -ForegroundColor Red
        Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
    }
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan

if ($success_count -gt 0) {
    Write-Host "SUCCESS: Downloaded $success_count of $($files.Count) files" -ForegroundColor Green
}
else {
    Write-Host "WARNING: No files downloaded (site may be down)" -ForegroundColor Yellow
    Write-Host "Try custom test .eml files instead" -ForegroundColor Yellow
}

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""

if ($success_count -gt 0) {
    Write-Host "Downloaded files:" -ForegroundColor Yellow
    Get-ChildItem -Path "nazri_corpus" -File -ErrorAction SilentlyContinue | ForEach-Object {
        $sizeMB = [math]::Round($_.Length/1MB, 2)
        Write-Host "  - $($_.Name) ($sizeMB MB)"
    }
    Write-Host ""
    Write-Host "Next step:" -ForegroundColor Yellow
    Write-Host "  python convert_mbox_to_eml.py phishing1.mbox eml_output/"
}

Write-Host ""
Set-Location ..
