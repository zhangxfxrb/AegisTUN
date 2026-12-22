$ErrorActionPreference = "Stop"

Write-Host "1. 安装 go-winres 工具以嵌入规范 PE 版本信息 (VERSIONINFO)、UAC 清单与盾牌图标..."
go install github.com/tc-hib/go-winres@latest

Write-Host "2. 生成 Windows amd64 资源文件 (.syso)..."
go-winres make --in winres/winres.json --out cmd/aegis-vpn/rsrc --arch amd64

Write-Host "3. 下载官方签名 Wintun 0.14.1 驱动 (amd64/wintun.dll)..."
if (-not (Test-Path "dist/wintun.dll")) {
    New-Item -ItemType Directory -Force -Path "dist" | Out-Null
    $zip = "dist/wintun.zip"
    Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $zip
    Expand-Archive -Path $zip -DestinationPath "dist/wintun_tmp" -Force
    Copy-Item "dist/wintun_tmp/wintun/bin/amd64/wintun.dll" "dist/wintun.dll"
    Remove-Item -Recurse -Force $zip, "dist/wintun_tmp"
}

Write-Host "4. 编译 AegisTUN.exe（保留标准符号表以降低杀毒软件启发式误报）..."
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"
go mod tidy
go build -tags "with_gvisor,with_quic,with_utls,with_wireguard,with_grpc,with_ech" -ldflags "-H windowsgui" -o dist/AegisTUN.exe ./cmd/aegis-vpn
Remove-Item -Force -ErrorAction SilentlyContinue cmd/aegis-vpn/rsrc_windows_amd64.syso

Write-Host "编译完成! 请以管理员身份运行 dist\AegisTUN.exe（需与 dist\wintun.dll 同目录）"
