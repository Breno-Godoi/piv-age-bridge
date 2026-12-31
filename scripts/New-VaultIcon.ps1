# SPDX-License-Identifier: MIT
# Deterministic Windows ICO rendition of integrations/veracrypt/assets/vault.svg.
param([string]$OutputDirectory = (Join-Path (Split-Path -Parent $PSScriptRoot) 'integrations\veracrypt\assets'))

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

function New-RoundedRectangle {
    param([single]$X, [single]$Y, [single]$Width, [single]$Height, [single]$Radius)
    $path = New-Object Drawing.Drawing2D.GraphicsPath
    $diameter = 2 * $Radius
    $path.AddArc($X, $Y, $diameter, $diameter, 180, 90)
    $path.AddArc(($X+$Width-$diameter), $Y, $diameter, $diameter, 270, 90)
    $path.AddArc(($X+$Width-$diameter), ($Y+$Height-$diameter), $diameter, $diameter, 0, 90)
    $path.AddArc($X, ($Y+$Height-$diameter), $diameter, $diameter, 90, 90)
    $path.CloseFigure()
    return ,$path
}

$sizes = @(16,24,32,48,64,256)
$frames = New-Object 'Collections.Generic.List[byte[]]'
foreach ($size in $sizes) {
    $bitmap = New-Object Drawing.Bitmap($size, $size, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $resources = New-Object Collections.ArrayList
    try {
        $graphics.Clear([Drawing.Color]::Transparent)
        $graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $graphics.ScaleTransform(($size/64.0), ($size/64.0))
        $navy = New-Object Drawing.SolidBrush([Drawing.ColorTranslator]::FromHtml('#15283f'))
        $blue = New-Object Drawing.SolidBrush([Drawing.ColorTranslator]::FromHtml('#254761'))
        $teal = New-Object Drawing.SolidBrush([Drawing.ColorTranslator]::FromHtml('#8ae2d8'))
        $gold = New-Object Drawing.SolidBrush([Drawing.ColorTranslator]::FromHtml('#ffd166'))
        $outerPen = New-Object Drawing.Pen([Drawing.ColorTranslator]::FromHtml('#71dbcf'), 2.0)
        $doorPen = New-Object Drawing.Pen([Drawing.ColorTranslator]::FromHtml('#8ae2d8'), 2.0)
        $dialPen = New-Object Drawing.Pen([Drawing.ColorTranslator]::FromHtml('#ffd166'), 3.0)
        $spokePen = New-Object Drawing.Pen([Drawing.ColorTranslator]::FromHtml('#ffd166'), 2.5)
        $spokePen.StartCap = $spokePen.EndCap = [Drawing.Drawing2D.LineCap]::Round
        foreach ($resource in @($navy,$blue,$teal,$gold,$outerPen,$doorPen,$dialPen,$spokePen)) { $null = $resources.Add($resource) }
        foreach ($footX in @(15,42)) {
            $path = New-RoundedRectangle $footX 53 7 6 1
            try { $graphics.FillPath($blue, $path) } finally { $path.Dispose() }
        }
        $path = New-RoundedRectangle 9 8 46 47 8
        try { $graphics.FillPath($navy, $path); $graphics.DrawPath($outerPen, $path) } finally { $path.Dispose() }
        $path = New-RoundedRectangle 15 14 34 35 5
        try { $graphics.FillPath($blue, $path); $graphics.DrawPath($doorPen, $path) } finally { $path.Dispose() }
        foreach ($hingeY in @(18,37)) {
            $path = New-RoundedRectangle 6 $hingeY 6 8 2
            try { $graphics.FillPath($teal, $path) } finally { $path.Dispose() }
        }
        $graphics.FillEllipse($navy, [single]22, [single]21.5, [single]20, [single]20)
        $graphics.DrawEllipse($dialPen, [single]22, [single]21.5, [single]20, [single]20)
        $graphics.DrawLine($spokePen, [single]22, [single]31.5, [single]42, [single]31.5)
        $graphics.DrawLine($spokePen, [single]32, [single]21.5, [single]32, [single]41.5)
        $graphics.FillEllipse($gold, [single]28.5, [single]28, [single]7, [single]7)
        $stream = New-Object IO.MemoryStream
        try {
            $bitmap.Save($stream, [Drawing.Imaging.ImageFormat]::Png)
            $frames.Add($stream.ToArray())
        } finally { $stream.Dispose() }
        if ($size -eq 256) { $bitmap.Save((Join-Path $OutputDirectory 'vault-preview.png'), [Drawing.Imaging.ImageFormat]::Png) }
    } finally {
        foreach ($resource in $resources) { $resource.Dispose() }
        $graphics.Dispose()
        $bitmap.Dispose()
    }
}

$file = [IO.File]::Create((Join-Path $OutputDirectory 'vault.ico'))
$writer = New-Object IO.BinaryWriter($file)
try {
    $writer.Write([uint16]0)
    $writer.Write([uint16]1)
    $writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($i=0; $i -lt $sizes.Count; $i++) {
        $dimension = if ($sizes[$i] -eq 256) { 0 } else { $sizes[$i] }
        $writer.Write([byte]$dimension)
        $writer.Write([byte]$dimension)
        $writer.Write([byte]0)
        $writer.Write([byte]0)
        $writer.Write([uint16]1)
        $writer.Write([uint16]32)
        $writer.Write([uint32]$frames[$i].Length)
        $writer.Write([uint32]$offset)
        $offset += $frames[$i].Length
    }
    foreach ($frame in $frames) { $writer.Write([byte[]]$frame) }
} finally { $writer.Dispose(); $file.Dispose() }
Write-Output (Join-Path $OutputDirectory 'vault.ico')
