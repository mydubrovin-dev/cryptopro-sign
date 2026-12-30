#requires -Version 5.1
<#
.SYNOPSIS
Создание и проверка откреплённой CMS/PKCS#7-подписи через КриптоПро CSP.
.DESCRIPTION
Создаёт файл <исходный файл>.sig (DER по умолчанию); исходник не меняется.
PIN не передаётся в командной строке: его при необходимости запрашивает КриптоПро.
.EXAMPLE
.\Sign-CryptoPro.ps1 -ListCertificates
.EXAMPLE
.\Sign-CryptoPro.ps1 -Path 'C:\Документы\договор.pdf' -Thumbprint 'ОТПЕЧАТОК' -WhatIf
.EXAMPLE
.\Sign-CryptoPro.ps1 -Path 'C:\Документы' -Filter '*.pdf' -Thumbprint 'ОТПЕЧАТОК'
.EXAMPLE
.\Sign-CryptoPro.ps1 -Path 'C:\Документы\договор.pdf' -Thumbprint 'ОТПЕЧАТОК' -VerifyOnly
#>
[CmdletBinding(SupportsShouldProcess=$true,DefaultParameterSetName='Interactive')]
param(
    [Parameter(Mandatory,ParameterSetName='List')][switch]$ListCertificates,
    [Parameter(Mandatory,ParameterSetName='Test')][switch]$SelfTest,
    [Parameter(Mandatory,ParameterSetName='GuiTest')][switch]$GuiSelfTest,
    [Parameter(Mandatory,ParameterSetName='Process',Position=0)][string[]]$Path,
    [Parameter(Mandatory,ParameterSetName='Process')][string]$Thumbprint,
    [Parameter(ParameterSetName='Process')][string]$Filter,
    [Parameter(ParameterSetName='Process')][switch]$Recurse,
    [Parameter(ParameterSetName='Process')][switch]$VerifyOnly,
    [ValidateSet('CurrentUser','LocalMachine')][string]$Store='CurrentUser',
    [Parameter(ParameterSetName='Process')][ValidateSet('DER','Base64')][string]$Format='DER',
    [string]$CsptestPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Normalize-Thumbprint([string]$Value) {
    $t=($Value -replace '[\s\u200E\u200F]','').ToUpperInvariant()
    if($t -notmatch '^[0-9A-F]{40}$'){throw 'Отпечаток должен содержать ровно 40 шестнадцатеричных символов.'}
    return $t
}
function Get-Csptest([string]$Specified) {
    if($Specified) {
        $f=Get-Item -LiteralPath $Specified
        if($f.PSIsContainer -or $f.Name -ine 'csptest.exe'){throw 'Укажи полный путь к csptest.exe.'}
        return $f.FullName
    }
    $candidates=@()
    if($env:ProgramW6432){$candidates+=Join-Path $env:ProgramW6432 'Crypto Pro\CSP\csptest.exe'}
    if($env:ProgramFiles){$candidates+=Join-Path $env:ProgramFiles 'Crypto Pro\CSP\csptest.exe'}
    $pf86=[Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    if($pf86){$candidates+=Join-Path $pf86 'Crypto Pro\CSP\csptest.exe'}
    foreach($p in ($candidates | Select-Object -Unique)){if(Test-Path -LiteralPath $p -PathType Leaf){return $p}}
    $c=Get-Command csptest.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if($c){return $c.Source}
    throw 'csptest.exe не найден. Установи КриптоПро CSP или укажи -CsptestPath.'
}
function Get-CertStorePath([string]$Location){return "Cert:\$Location\My"}
function Find-Certificate([string]$Location,[string]$Hash,[bool]$NeedPrivateKey){
    $found=@(Get-ChildItem -LiteralPath (Get-CertStorePath $Location) | Where-Object {$_.Thumbprint -eq $Hash})
    if($found.Count -ne 1){throw "Сертификат не найден или неоднозначен в $Location\My. Используй -ListCertificates."}
    $cert=$found[0]
    if($NeedPrivateKey){
        if(-not $cert.HasPrivateKey){throw 'У выбранного сертификата нет доступного закрытого ключа.'}
        $now=Get-Date
        if($cert.NotBefore -gt $now -or $cert.NotAfter -le $now){throw 'Срок действия сертификата не подходит для создания подписи.'}
    }
    return $cert
}
function Get-SourceFiles([string[]]$Inputs,[string]$Mask,[bool]$Recursive){
    $seen=@{}; $result=@()
    foreach($item in $Inputs){
        $obj=Get-Item -LiteralPath $item
        if($obj.PSIsContainer){
            if([string]::IsNullOrWhiteSpace($Mask)){throw 'Для папки обязательно укажи -Filter, например *.pdf.'}
            $children=@(Get-ChildItem -LiteralPath $obj.FullName -File -Filter $Mask -Recurse:$Recursive)
        }else{$children=@($obj)}
        foreach($f in $children){
            if(@('.sig','.sgn','.p7s','.p7m') -contains $f.Extension.ToLowerInvariant()){continue}
            if(-not $seen.ContainsKey($f.FullName)){$seen[$f.FullName]=$true;$result+=$f.FullName}
        }
    }
    if($result.Count -eq 0){throw 'Не найдено исходных файлов. Файлы подписи исключаются.'}
    return $result
}
function New-SignArgs([string]$InputFile,[string]$Signature,[string]$CertificateHash,[string]$Location,[bool]$Base64){
    $storeArg=if($Location -eq 'LocalMachine'){'-MY'}else{'-my'}
    $a=@('-sfsign','-sign','-detached','-add','-addsigtime',$storeArg,$CertificateHash,'-in',$InputFile,'-out',$Signature)
    if($Base64){$a+='-base64'}
    return $a
}
function New-VerifyArgs([string]$InputFile,[string]$Signature,[string]$CertificateHash,[string]$Location,[bool]$Base64){
    $storeArg=if($Location -eq 'LocalMachine'){'-MY'}else{'-my'}
    $a=@('-sfsign','-verify','-detached',$storeArg,$CertificateHash,'-in',$InputFile,'-signature',$Signature)
    if($Base64){$a+='-base64'}
    return $a
}
function Assert-CspResult([int]$ExitCode,[string]$Output,[bool]$IsVerify){
    $codes=[regex]::Matches($Output,'(?i)ErrorCode\s*:\s*0x([0-9a-f]{8})')
    if($ExitCode -ne 0 -or $codes.Count -eq 0 -or $codes[$codes.Count-1].Groups[1].Value -ne '00000000'){
        $last=if($codes.Count){'0x'+$codes[$codes.Count-1].Groups[1].Value}else{'не найден'}
        throw "КриптоПро завершился ошибкой. ExitCode=$ExitCode, ErrorCode=$last."
    }
    if($IsVerify -and (($Output -notmatch '(?i)detached\s+signature\s+was\s+verified\s+OK') -or ($Output -match '(?i)signature\s+was\s+NOT\s+verified'))){
        throw 'КриптоПро не подтвердил успешную проверку откреплённой подписи.'
    }
}
function Invoke-Csptest([string]$Exe,[string[]]$Arguments,[bool]$IsVerify){
    $old=$ErrorActionPreference
    $ErrorActionPreference='Continue'
    try{
        $lines=@(& $Exe @Arguments 2>&1)
        $rc=$LASTEXITCODE
    }finally{$ErrorActionPreference=$old}
    $output=($lines | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
    try {Assert-CspResult $rc $output $IsVerify}
    catch {Write-Host $output; throw}
    Write-Verbose $output
}
function Test-FileUnchanged([string]$File,[string]$Hash){
    if((Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -ne $Hash){
        throw 'Исходный файл изменился в процессе операции. Подпись не будет опубликована.'
    }
}
function Invoke-SignOne([string]$File,[string]$Exe,[string]$CertificateHash,[string]$Location,[bool]$Base64,[scriptblock]$Runner){
    $final=$File+'.sig'
    if(Test-Path -LiteralPath $final){throw "Подпись уже существует: $final. Перезапись запрещена."}
    $temp=Join-Path ([IO.Path]::GetDirectoryName($File)) ('.cryptopro-'+[guid]::NewGuid().ToString('N')+'.sig')
    if(Test-Path -LiteralPath $temp){throw 'Неожиданный конфликт временного имени.'}
    $before=(Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash
    try{
        & $Runner $Exe (New-SignArgs $File $temp $CertificateHash $Location $Base64) $false
        if(-not (Test-Path -LiteralPath $temp -PathType Leaf)){throw 'КриптоПро не создал файл подписи.'}
        if((Get-Item -LiteralPath $temp).Length -le 0){throw 'Файл подписи пуст.'}
        Test-FileUnchanged $File $before
        & $Runner $Exe (New-VerifyArgs $File $temp $CertificateHash $Location $Base64) $true
        Test-FileUnchanged $File $before
        [IO.File]::Move($temp,$final)
        return $final
    }finally{
        if(Test-Path -LiteralPath $temp -PathType Leaf){Remove-Item -LiteralPath $temp -Force}
    }
}
function Invoke-SelfTests {
    function Assert-True([bool]$Condition,[string]$Label){
        if(-not $Condition){throw "TEST FAILED: $Label"}
        Write-Output "PASS: $Label"
    }
    $th='0123456789ABCDEF0123456789ABCDEF01234567'
    Assert-True ((Normalize-Thumbprint (' '+$th.ToLowerInvariant()+' ')) -eq $th) 'thumbprint normalization'
    $bad=$false; try { $null=Normalize-Thumbprint 'ab123' } catch {$bad=$true}
    Assert-True $bad 'invalid thumbprint rejected'
    $s=New-SignArgs 'C:\Папка с пробелом\Документ.pdf' 'C:\Папка с пробелом\Документ.pdf.sig' $th 'CurrentUser' $false
    Assert-True (($s -contains '-sign') -and ($s -contains '-detached') -and ($s -contains '-add') -and ($s -contains '-my') -and ($s -notcontains '-password') -and ($s -notcontains '-base64') -and ($s -contains 'C:\Папка с пробелом\Документ.pdf')) 'DER sign flags / Unicode and spaces'
    $v=New-VerifyArgs 'a.pdf' 'a.pdf.sig' $th 'LocalMachine' $true
    Assert-True (($v -ccontains '-MY') -and ($v -contains '-verify') -and ($v -contains '-signature') -and ($v -contains '-base64')) 'verify store and Base64'
    Assert-CspResult 0 ('Detached Signature was verified OK'+[Environment]::NewLine+'[ErrorCode: 0x00000000]') $true
    Write-Output 'PASS: confirmed verification accepted'
    foreach($badCase in @(
        @{Rc=1;Out='[ErrorCode: 0x00000000]';Verify=$false},
        @{Rc=0;Out='[ErrorCode: 0x80090008]';Verify=$false},
        @{Rc=0;Out='[ErrorCode: 0x00000000]';Verify=$true},
        @{Rc=0;Out='Detached Signature was NOT verified [ErrorCode: 0x00000000]';Verify=$true}
    )){
        $bad=$false;try{Assert-CspResult $badCase.Rc $badCase.Out $badCase.Verify}catch{$bad=$true}
        Assert-True $bad 'unverified or failed operation rejected'
    }
    $root=Join-Path ([IO.Path]::GetTempPath()) ('cryptopro-selftest-'+[guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    $src=Join-Path $root 'Документ № 1.pdf'
    $sig=$src+'.sig'
    [IO.File]::WriteAllText($src,'SYNTHETIC DATA')
    try{
        $bad=$false;try{$null=Get-SourceFiles @($root) '' $false}catch{$bad=$true}
        Assert-True $bad 'folder requires explicit filter'
        $fs=@(Get-SourceFiles @($src,$src) '' $false)
        Assert-True ($fs.Count -eq 1) 'duplicate input eliminated'
        $mock={param($exe,$a,$verify) if(-not $verify){[IO.File]::WriteAllBytes($a[[Array]::IndexOf($a,'-out')+1],[byte[]](1,2,3))}}
        $hash=(Get-FileHash -LiteralPath $src).Hash
        $final=Invoke-SignOne $src 'mock' $th 'CurrentUser' $false $mock
        Assert-True (($final -eq $sig) -and (Test-Path -LiteralPath $sig) -and ((Get-FileHash -LiteralPath $src).Hash -eq $hash)) 'atomic output / source preserved (mock)'
        $bad=$false;try{$null=Invoke-SignOne $src 'mock' $th 'CurrentUser' $false $mock}catch{$bad=$true}
        Assert-True $bad 'existing signature not overwritten'
        Assert-True ((@(Get-SourceFiles @($root) '*' $false)).Count -eq 1) 'existing signatures excluded'
        Remove-Item -LiteralPath $sig -Force
        $badMock={param($exe,$a,$verify) if($verify){throw 'simulated verification failure'}else{[IO.File]::WriteAllBytes($a[[Array]::IndexOf($a,'-out')+1],[byte[]](1))}}
        $bad=$false;try{$null=Invoke-SignOne $src 'mock' $th 'CurrentUser' $false $badMock}catch{$bad=$true}
        Assert-True ($bad -and -not (Test-Path -LiteralPath $sig) -and @(Get-ChildItem -LiteralPath $root -Filter '.cryptopro-*.sig' -Force).Count -eq 0) 'failed verify leaves no published signature or temporary signature'
    }finally{
        if(Test-Path -LiteralPath $sig -PathType Leaf){Remove-Item -LiteralPath $sig -Force}
        if(Test-Path -LiteralPath $src -PathType Leaf){Remove-Item -LiteralPath $src -Force}
        if(@(Get-ChildItem -LiteralPath $root -Force).Count -eq 0){Remove-Item -LiteralPath $root}
    }
    Write-Output 'SELF-TEST PASSED. Mock tests only; no real certificate used.'
}

function Get-InteractiveCertificates {
    $now=Get-Date
    foreach($location in @('CurrentUser','LocalMachine')){
        try {
            $certs=@(Get-ChildItem -LiteralPath (Get-CertStorePath $location) -ErrorAction Stop)
            foreach($c in $certs){
                if(-not $c.HasPrivateKey -or $c.NotBefore -gt $now -or $c.NotAfter -le $now){continue}
                $usage=@($c.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.15'})
                if($usage.Count -gt 0){
                    $allowed=[System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::NonRepudiation
                    if(($usage[0].KeyUsages -band $allowed) -eq 0){continue}
                }
                [pscustomobject]@{Store=$location;Subject=$c.Subject;Issuer=$c.Issuer;Thumbprint=$c.Thumbprint;Expires=$c.NotAfter;Algorithm=$c.PublicKey.Oid.FriendlyName}
            }
        } catch {Write-Warning "Не удалось прочитать хранилище $($location): $($_.Exception.Message)"}
    }
}
function Get-GuiFiles([string[]]$Inputs,[bool]$Recursive) {
    # Snapshot files before signing. Never traverse reparse-point directories.
    $seen=@{}; $pending=New-Object 'System.Collections.Generic.Queue[string]'
    foreach($inputPath in $Inputs){$pending.Enqueue($inputPath)}
    while($pending.Count){
        $obj=Get-Item -LiteralPath $pending.Dequeue() -Force
        if(($obj.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){continue}
        if($obj.PSIsContainer){
            foreach($child in (Get-ChildItem -LiteralPath $obj.FullName -Force)){
                if(-not $child.PSIsContainer -or $Recursive){$pending.Enqueue($child.FullName)}
            }
        }elseif(@('.sig','.sgn','.p7s','.p7m') -notcontains $obj.Extension.ToLowerInvariant()){
            if(-not $seen.ContainsKey($obj.FullName)){$seen[$obj.FullName]=$true; $obj.FullName}
        }
    }
}
function New-InteractiveForm([object[]]$Certificates) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()
    $form=New-Object Windows.Forms.Form
    $form.Text='КриптоПро — откреплённая подпись'
    $form.StartPosition='CenterScreen'
    $form.Size=New-Object Drawing.Size(940,690)
    $form.MinimumSize=New-Object Drawing.Size(940,690)
    $form.Font=New-Object Drawing.Font('Segoe UI',10)
    $form.AutoScaleMode='Font'
    function Add-Control($type,$caption,$x,$y,$w,$h){
        $c=New-Object "Windows.Forms.$type"
        $c.Text=$caption; $c.Location=New-Object Drawing.Point($x,$y)
        $c.Size=New-Object Drawing.Size($w,$h); $form.Controls.Add($c); return $c
    }
    $null=Add-Control Label '1. Выберите действующий сертификат с закрытым ключом:' 12 12 880 25
    $grid=Add-Control DataGridView '' 12 40 900 170
    $grid.ReadOnly=$true; $grid.AllowUserToAddRows=$false; $grid.AllowUserToDeleteRows=$false; $grid.AllowUserToResizeRows=$false
    $grid.SelectionMode='FullRowSelect'; $grid.MultiSelect=$false; $grid.RowHeadersVisible=$false
    foreach($col in @(@('Subject','Владелец',360),@('Expires','Действует до',120),@('Store','Хранилище',125),@('Algorithm','Алгоритм',150),@('Thumbprint','Отпечаток',280))){
        $i=$grid.Columns.Add($col[0],$col[1]); $grid.Columns[$i].Width=$col[2]; $grid.Columns[$i].SortMode='NotSortable'
    }
    foreach($cert in $Certificates){
        $i=$grid.Rows.Add([object[]]@($cert.Subject,$cert.Expires.ToString('dd.MM.yyyy HH:mm'),$cert.Store,$cert.Algorithm,$cert.Thumbprint))
        $grid.Rows[$i].Tag=$cert
    }
    $grid.ClearSelection()
    $detail=Add-Control TextBox '' 12 215 900 70
    $detail.ReadOnly=$true; $detail.Multiline=$true; $detail.ScrollBars='Vertical'
    $null=Add-Control Label '2. Выберите файл(ы) или папку:' 12 294 880 23
    $fileBtn=Add-Control Button 'Выбрать файл(ы)...' 12 320 185 34
    $folderBtn=Add-Control Button 'Выбрать папку...' 205 320 180 34
    $recursive=Add-Control CheckBox 'Включая вложенные папки' 400 320 260 34
    $recursive.Enabled=$false
    $base64=Add-Control CheckBox 'Base64 (по умолчанию DER)' 665 320 250 34
    $list=Add-Control ListBox '' 12 360 900 190
    $list.HorizontalScrollbar=$true
    $status=Add-Control Label 'Файлы не выбраны.' 12 558 900 30
    $sign=Add-Control Button 'Подписать и проверить' 610 593 185 40
    $cancel=Add-Control Button 'Отмена' 806 593 106 40
    $cancel.DialogResult=[Windows.Forms.DialogResult]::Cancel
    $form.CancelButton=$cancel; $sign.Enabled=$false
    foreach($c in @($grid,$detail,$list,$status)){ $c.Anchor='Top, Left, Right' }
    $list.Anchor='Top, Bottom, Left, Right'; $status.Anchor='Bottom, Left, Right'
    foreach($c in @($sign,$cancel)){$c.Anchor='Bottom, Right'}
    return [pscustomobject]@{Form=$form;Grid=$grid;Detail=$detail;FileButton=$fileBtn;FolderButton=$folderBtn;Recursive=$recursive;Base64=$base64;List=$list;Status=$status;Sign=$sign}
}
function Select-InteractiveJob([string]$ExePath) {
    $certs=@(Get-InteractiveCertificates)
    if($certs.Count -eq 0){throw 'Не найдено действующих сертификатов с закрытым ключом и допустимым назначением. Проверьте установку сертификата и подключение носителя.'}
    $ui=New-InteractiveForm $certs
    $state=@{Inputs=@();Files=@();Existing=@();Job=$null;Folder=$false}
    $refresh={
        $ui.List.Items.Clear(); $state.Files=@(); $state.Existing=@()
        try{
            if($state.Inputs.Count){
                $all=@(Get-GuiFiles $state.Inputs ([bool]$ui.Recursive.Checked) | Sort-Object)
                foreach($file in $all){
                    if(Test-Path -LiteralPath ($file+'.sig')){
                        $state.Existing+= $file
                        $null=$ui.List.Items.Add("[ПРОПУСК: .sig уже есть] $file")
                    }else{
                        $state.Files+= $file
                        $null=$ui.List.Items.Add($file)
                    }
                }
            }
            $ui.Status.Text="К подписанию: $($state.Files.Count); уже есть подпись: $($state.Existing.Count)."
        }catch{
            $ui.List.Items.Clear(); $state.Files=@();$state.Existing=@()
            $ui.Status.Text="Ошибка чтения списка: $($_.Exception.Message)"
        }
        $ui.Sign.Enabled=($state.Files.Count -gt 0 -and $ui.Grid.SelectedRows.Count -eq 1)
        $ui.Recursive.Enabled=$state.Folder
    }
    $ui.Grid.add_SelectionChanged({
        if($ui.Grid.SelectedRows.Count -eq 1){
            $c=$ui.Grid.SelectedRows[0].Tag
            $ui.Detail.Text="Владелец: $($c.Subject)" + [Environment]::NewLine + "Издатель: $($c.Issuer)" + [Environment]::NewLine + "Отпечаток: $($c.Thumbprint) | $($c.Store)"
        }else{$ui.Detail.Text=''}
        $ui.Sign.Enabled=($state.Files.Count -gt 0 -and $ui.Grid.SelectedRows.Count -eq 1)
    })
    $ui.FileButton.add_Click({
        $d=New-Object Windows.Forms.OpenFileDialog
        try{
            $d.Filter='Все файлы (*.*)|*.*'; $d.Multiselect=$true; $d.CheckFileExists=$true
            $d.Title='Выберите файлы для подписания'
            if($d.ShowDialog($ui.Form) -eq [Windows.Forms.DialogResult]::OK){
                $state.Inputs=@($d.FileNames);$state.Folder=$false;$ui.Recursive.Checked=$false; & $refresh
            }
        }finally{$d.Dispose()}
    })
    $ui.FolderButton.add_Click({
        $d=New-Object Windows.Forms.FolderBrowserDialog
        try{
            $d.Description='Выберите папку с файлами';$d.ShowNewFolderButton=$false
            if($d.ShowDialog($ui.Form) -eq [Windows.Forms.DialogResult]::OK){
                $state.Inputs=@($d.SelectedPath);$state.Folder=$true; & $refresh
            }
        }finally{$d.Dispose()}
    })
    $ui.Recursive.add_CheckedChanged({& $refresh})
    $ui.Sign.add_Click({
        # Confirm exactly the displayed snapshot; no re-enumeration after consent.
        if($ui.Grid.SelectedRows.Count -ne 1 -or $state.Files.Count -eq 0){return}
        $c=$ui.Grid.SelectedRows[0].Tag
        $format=if($ui.Base64.Checked){'Base64'}else{'DER'}
        $msg="Сертификат: $($c.Subject)" + [Environment]::NewLine + "Отпечаток: $($c.Thumbprint)" + [Environment]::NewLine + "Хранилище: $($c.Store)" + [Environment]::NewLine + "Подписать и проверить $($state.Files.Count) файл(ов) в показанном списке? Формат: $format." + [Environment]::NewLine + "Существующие подписи не перезаписываются."
        if([Windows.Forms.MessageBox]::Show($ui.Form,$msg,'Подтвердите подписание','YesNo','Question','Button2') -eq [Windows.Forms.DialogResult]::Yes){
            $state.Job=[pscustomobject]@{Certificate=$c;Files=@($state.Files);Skipped=$state.Existing.Count;Base64=[bool]$ui.Base64.Checked}
            $ui.Form.DialogResult=[Windows.Forms.DialogResult]::OK
            $ui.Form.Close()
        }
    })
    $ui.Form.add_Shown({$ui.Grid.ClearSelection(); $ui.Detail.Text=''; $ui.Sign.Enabled=$false})
    try { $null=$ui.Form.ShowDialog(); return $state.Job } finally { $ui.Form.Dispose() }
}
function Invoke-GuiTests {
    $fake=[pscustomobject]@{Store='CurrentUser';Subject='TEST CERT';Issuer='TEST CA';Thumbprint=('A'*40);Expires=(Get-Date).AddDays(1);Algorithm='Test'}
    $ui=New-InteractiveForm @($fake)
    try {
        if($ui.Grid.Rows.Count -ne 1 -or $ui.Grid.Rows[0].Tag.Thumbprint -ne ('A'*40) -or $ui.Sign.Enabled){throw 'GUI test failed'}
        Write-Output 'PASS: GUI controls, certificate identity and disabled signing'
    }finally{$ui.Form.Dispose()}
    $dir=Join-Path ([IO.Path]::GetTempPath()) ('cryptopro-gui-test-'+[guid]::NewGuid().ToString('N'))
    $sub=Join-Path $dir 'nested'
    New-Item -ItemType Directory -Path $sub | Out-Null
    $a=Join-Path $dir 'Тест с пробелами.txt';$b=Join-Path $dir 'no_extension';$sig=$a+'.sig';$nested=Join-Path $sub 'file.bin'
    try {
        foreach($f in @($a,$b,$sig,$nested)){[IO.File]::WriteAllText($f,'TEST')}
        if(@(Get-GuiFiles @($dir) $false).Count -ne 2){throw 'Nonrecursive folder test failed'}
        Write-Output 'PASS: all top-level files including extensionless, signatures excluded'
        if(@(Get-GuiFiles @($dir) $true).Count -ne 3){throw 'Recursive folder test failed'}
        Write-Output 'PASS: recursive folder selection, signatures excluded'
        if(@(Get-GuiFiles @($a,$a,$b) $false).Count -ne 2){throw 'Dedup test failed'}
        Write-Output 'PASS: multiple file selection deduplicated'
    }finally{
        foreach($f in @($a,$b,$sig,$nested)){if(Test-Path -LiteralPath $f -PathType Leaf){Remove-Item -LiteralPath $f}}
        if(Test-Path -LiteralPath $sub){Remove-Item -LiteralPath $sub}
        if(Test-Path -LiteralPath $dir){Remove-Item -LiteralPath $dir}
    }
    Write-Output 'GUI SELF-TEST PASSED. No real certificate used.'
}
if($GuiSelfTest){Invoke-GuiTests;return}
if($PSCmdlet.ParameterSetName -eq 'Interactive'){
    Add-Type -AssemblyName System.Windows.Forms
    try{
        if([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA'){throw 'Запустите через Start-Signing.cmd или PowerShell с параметром -STA.'}
        $exe=Get-Csptest $CsptestPath
        $job=Select-InteractiveJob $exe
        if($null -eq $job){return}
        $thumb=Normalize-Thumbprint $job.Certificate.Thumbprint
        $location=$job.Certificate.Store
        $null=Find-Certificate $location $thumb $true
        $runner={param($exePath,$argsArray,$ver) Invoke-Csptest $exePath $argsArray $ver}
        $ok=0;$failed=0;$notRun=0;$n=0;$errors=@()
        foreach($file in $job.Files){
            $n++
            Write-Progress -Activity 'Подписание и проверка КриптоПро' -Status "$n из $($job.Files.Count): $([IO.Path]::GetFileName($file))" -PercentComplete ([int](100*$n/$job.Files.Count))
            try{
                if($PSCmdlet.ShouldProcess($file,'Создать и проверить откреплённую подпись')){
                    $null=Find-Certificate $location $thumb $true
                    $signature=Invoke-SignOne $file $exe $thumb $location $job.Base64 $runner
                    $ok++; Write-Host "OK: $signature"
                }else{$notRun++}
            }catch{
                $failed++;$errors+= "$file : $($_.Exception.Message)";Write-Warning $errors[-1]
            }
        }
        Write-Progress -Activity 'Подписание и проверка КриптоПро' -Completed
        $summary="Подписано и проверено: $ok" + [Environment]::NewLine + "Пропущено (уже есть .sig): $($job.Skipped)" + [Environment]::NewLine + "Не запущено: $notRun" + [Environment]::NewLine + "Ошибки: $failed"
        if($failed){$summary += [Environment]::NewLine + 'Подробности ошибок в окне PowerShell.'}
        $icon=if($failed){'Warning'}else{'Information'}
        $null=[Windows.Forms.MessageBox]::Show($summary,'Результат',$([Windows.Forms.MessageBoxButtons]::OK),$([Windows.Forms.MessageBoxIcon]$icon))
        if($failed){throw "Ошибки при подписании: $failed."}
    }catch{
        $null=[Windows.Forms.MessageBox]::Show($_.Exception.Message,'КриптоПро: ошибка','OK','Error')
        throw
    }
    return
}

if($SelfTest){Invoke-SelfTests;return}
if($ListCertificates){
    Get-ChildItem -LiteralPath (Get-CertStorePath $Store) |
        Where-Object {$_.HasPrivateKey -and $_.NotBefore -le (Get-Date) -and $_.NotAfter -gt (Get-Date)} |
        Select-Object @{n='Store';e={$Store}},Subject,Thumbprint,NotBefore,NotAfter,@{n='PublicKeyOID';e={$_.PublicKey.Oid.Value}},HasPrivateKey
    return
}
$exe=Get-Csptest $CsptestPath
$thumb=Normalize-Thumbprint $Thumbprint
$cert=Find-Certificate $Store $thumb (-not $VerifyOnly)
$files=@(Get-SourceFiles $Path $Filter ([bool]$Recurse))
$base64=$Format -eq 'Base64'
$runner={param($exePath,$argsArray,$ver) Invoke-Csptest $exePath $argsArray $ver}
$failed=0
foreach($file in $files){
    $target=$file+'.sig'
    try{
        if($VerifyOnly){
            if(-not (Test-Path -LiteralPath $target -PathType Leaf)){throw "Подпись не найдена: $target"}
            if($PSCmdlet.ShouldProcess($target,'Проверить откреплённую подпись')){
                & $runner $exe (New-VerifyArgs $file $target $thumb $Store $base64) $true
                Write-Output ([pscustomobject]@{File=$file;Signature=$target;Status='Verified'})
            }
        }else{
            if(Test-Path -LiteralPath $target){throw "Подпись уже существует: $target"}
            if($PSCmdlet.ShouldProcess($file,"Подписать через КриптоПро ($thumb) и проверить")){
                $sig=Invoke-SignOne $file $exe $thumb $Store $base64 $runner
                Write-Output ([pscustomobject]@{File=$file;Signature=$sig;Status='SignedAndVerified'})
            }
        }
    }catch{
        $failed++
        Write-Warning ("{0}: {1}" -f $file,$_.Exception.Message)
    }
}
if($failed -gt 0){throw "Неудачных операций: $failed из $($files.Count). Смотри предупреждения."}
