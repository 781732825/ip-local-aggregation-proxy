# Build script for IPProxy.
#
# Two things make this non-trivial and worth scripting:
#   1. The transparent hijack feature uses cgo, so a C compiler must be found.
#   2. The console must be built before the Go binary, because it is embedded.
#
# The script reports which link mode it achieved instead of failing silently on
# a static-link problem.

param(
    [switch]$SkipWeb
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $root
try {
    Write-Host '== 检查工具链 ==' -ForegroundColor Cyan

    $go = Get-Command go -ErrorAction SilentlyContinue
    if (-not $go) { throw '未找到 go，请先安装 Go 并加入 PATH' }
    Write-Host ("go: " + (& go version))

    # TDM-GCC is not on PATH by default on this machine; look in the usual spots.
    $gcc = $null
    foreach ($cand in @(
            'C:\TDM-GCC-64\bin\gcc.exe',
            'C:\msys64\mingw64\bin\gcc.exe',
            'C:\Program Files\mingw-w64\bin\gcc.exe')) {
        if (Test-Path $cand) { $gcc = $cand; break }
    }
    if (-not $gcc) {
        $cmd = Get-Command gcc -ErrorAction SilentlyContinue
        if ($cmd) { $gcc = $cmd.Source }
    }
    if (-not $gcc) {
        throw '未找到 gcc。透明劫持需要 cgo，请安装 TDM-GCC 或 mingw-w64 并设置 CC 环境变量。'
    }
    Write-Host ("gcc: " + $gcc)
    $gccDir = Split-Path -Parent $gcc
    $env:PATH = "$gccDir;$env:PATH"
    $env:CGO_ENABLED = '1'
    $env:CC = $gcc

    if (-not $SkipWeb) {
        Write-Host '== 构建前端 ==' -ForegroundColor Cyan
        Push-Location web
        if (-not (Test-Path node_modules)) {
            & npm install --no-audit --no-fund
            if ($LASTEXITCODE -ne 0) { throw 'npm install 失败' }
        }
        & npm run build
        if ($LASTEXITCODE -ne 0) { throw '前端构建失败' }
        Pop-Location
    } else {
        Write-Host '== 跳过前端构建（-SkipWeb）=='
    }

    Write-Host '== 构建后端 ==' -ForegroundColor Cyan
    $ldflags = '-s -w'
    $out = 'ipproxy.exe'
    # Always build the windowed-less console binary: the service wrapper needs
    # stdout/stderr, and the panel is a browser page, not a GUI.
    & go build -trimpath -ldflags $ldflags -o $out ./cmd/ipproxy
    if ($LASTEXITCODE -ne 0) { throw 'Go 构建失败' }

    # The hijack test binary ships alongside the main one. It exists because the
    # obvious way to test a process-name hijack rule -- using the terminal or editor
    # already running -- redirects the traffic carrying the test results.
    & go build -trimpath -ldflags $ldflags -o 'hijacktest.exe' ./cmd/hijacktest
    if ($LASTEXITCODE -ne 0) { throw '构建 hijacktest.exe 失败' }

    # Verify the embedded console actually made it in; a stale dist silently
    # ships an outdated UI otherwise.
    $dist = Join-Path $root 'internal/webui/dist/index.html'
    if (-not (Test-Path $dist)) {
        throw 'internal/webui/dist 缺失，控制台未嵌入二进制'
    }

    $size = (Get-Item $out).Length / 1MB
    Write-Host ("== 完成: {0} ({1:N1} MB) 与 hijacktest.exe ==" -f $out, $size) -ForegroundColor Green

    # Report the real import table instead of guessing. TDM-GCC links libgcc and
    # libwinpthread statically by default, so this usually prints only KERNEL32
    # and msvcrt; telling users to ship DLLs they do not need causes pointless
    # support questions.
    $objdump = Join-Path $gccDir 'objdump.exe'
    if (Test-Path $objdump) {
        $dlls = & $objdump -p $out | Select-String 'DLL Name:' |
            ForEach-Object { ($_ -split 'DLL Name:')[1].Trim() } | Sort-Object -Unique
        Write-Host '依赖的 DLL：' -NoNewline
        Write-Host ($dlls -join ', ')
        $needGcc = $dlls | Where-Object { $_ -match 'libgcc|libwinpthread' }
        if ($needGcc) {
            Write-Host '警告：二进制动态链接了 GCC 运行时，目标机器需要随包分发：' -ForegroundColor Yellow
            foreach ($dll in $needGcc) { Write-Host ("  " + $dll) }
        } else {
            Write-Host 'GCC 运行时已静态链接，目标机器无需额外 DLL。' -ForegroundColor Green
        }
    }
}
finally {
    Pop-Location
}
