<#
.SYNOPSIS
    Check Entra ID Password Protection
    
.DESCRIPTION
    Este script cria uma interface gráfica (Windows Forms) que atua como uma esteira
    de validação híbrida de senhas. Ele exibe análises e recomendações dinamicamente
    conforme o usuário seleciona cada senha na tabela.

.NOTES
    Nome do Arquivo : Check-Terms-Password-Protection-v3.ps1
    Autor           : Engenharia de Identidades / Segurança da Informação
    Versão          : 3.3.0
#>

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# --- DEFINIÇÃO DINÂMICA DO DIRETÓRIO DO SCRIPT ---
$ScriptFolder = if ([string]::IsNullOrEmpty($PSScriptRoot)) { Get-Location } else { $PSScriptRoot }

$configFile    = Join-Path $ScriptFolder "config.json"
$defaultTerms  = Join-Path $ScriptFolder "termos.txt"
$defaultPass   = Join-Path $ScriptFolder "senhas.txt"

$defaultGlobalList = @("senha", "mudar", "password", "teste", "qwerty", "asdfgh", "123456", "2026")

$defaultConfig = @{
    PathTerms     = $defaultTerms
    PathPasswords = $defaultPass
    GlobalTerms   = $defaultGlobalList
}

if (Test-Path $configFile) {
    try {
        $config = Get-Content $configFile -Raw | ConvertFrom-Json
        if (!$config.PathTerms) { $config.PathTerms = $defaultTerms }
        if (!$config.PathPasswords) { $config.PathPasswords = $defaultPass }
        if (!$config.GlobalTerms) { $config.GlobalTerms = $defaultGlobalList }
    } catch { $config = $defaultConfig }
} else {
    $config = $defaultConfig
    $config | ConvertTo-Json -Depth 4 | Out-File $configFile -Encoding utf8 -Force
}

$script:GpoMinLength = 10
$script:GpoComplexity = $true

$adPolicySummary = "GPO AD: Módulo ActiveDirectory indisponível. Usando padrão local (Mínimo: 10 chars / Complexidade: Ativa)."
try {
    if (Get-Module -ListAvailable -Name ActiveDirectory) {
        $policy = Get-ADDefaultDomainPasswordPolicy
        if ($policy) {
            $script:GpoMinLength = $policy.MinPasswordLength
            $script:GpoComplexity = $policy.ComplexityEnabled
            $adPolicySummary = "GPO AD Ativa -> Tam. Mínimo: $script:GpoMinLength | Complexidade: $script:GpoComplexity"
        }
    }
} catch { $adPolicySummary = "GPO AD: Não foi possível ler as políticas do domínio. Usando padrão local." }

$mapaLeet = @{ '4'='a'; '@'='a'; '0'='o'; '1'='i'; '!'='i'; 'l'='i'; '3'='e'; '5'='s'; '$'='s'; '7'='t'; '8'='b' }

function Get-Normalized ([string]$text) {
    if ([string]::IsNullOrWhiteSpace($text)) { return "" }
    $text = $text.ToLowerInvariant()
    foreach ($key in $mapaLeet.Keys) { $text = $text.Replace($key, $mapaLeet[$key]) }
    return $text
}

function Invoke-EntraIdAnalysis {
    param(
        [string[]]$ListaSenhasRaw,
        [string[]]$ListaTermosRaw
    )
    
    $listaGlobalDinamica = $config.GlobalTerms
    $listaCustom = $ListaTermosRaw | Where-Object { $_.Trim().Length -ge 4 }
    $todosOsTermos = ($listaGlobalDinamica + $listaCustom) | Select-Object -Unique

    $resultados = New-Object System.Collections.Generic.List[Object]

    foreach ($pwd in $ListaSenhasRaw) {
        $pwd = $pwd.Trim()
        if ([string]::IsNullOrEmpty($pwd)) { continue }

        $passouGPO = $true
        $motivoErroGPO = ""
        
        if ($pwd.Length -lt $script:GpoMinLength) {
            $passouGPO = $false
            $motivoErroGPO = "GPO Local (Tamanho mínimo de $script:GpoMinLength char não atingido)"
        }
        
        if ($script:GpoComplexity -and $passouGPO) {
            $count = 0
            if ($pwd -cmatch '[A-Z]') { $count++ }
            if ($pwd -cmatch '[a-z]') { $count++ }
            if ($pwd -match '[0-9]') { $count++ }
            if ($pwd -match '[^a-zA-Z0-9]') { $count++ }
            
            if ($count -lt 3) { 
                $passouGPO = $false 
                $motivoErroGPO = "GPO Local (Não atende os requisitos de complexidade)"
            }
        }

        if ($passouGPO) {
            $normPwd = Get-Normalized $pwd
            $termosEncontrados = @()
            $indicesOcupados = @()

            foreach ($termo in ($todosOsTermos | Sort-Object Length -Descending)) {
                $normTermo = Get-Normalized $termo.Trim()
                if ($normTermo.Length -eq 0) { continue }
                $index = $normPwd.IndexOf($normTermo)
                
                while ($index -ge 0) {
                    if ($termosEncontrados -notcontains $termo) { $termosEncontrados += $termo }
                    for ($i = $index; $i -lt ($index + $normTermo.Length); $i++) {
                        if ($indicesOcupados -notcontains $i) { $indicesOcupados += $i }
                    }
                    $index = $normPwd.IndexOf($normTermo, $index + 1)
                }
            }

            $sobraCount = 0
            $caracteresSobra = @()
            for ($i = 0; $i -lt $pwd.Length; $i++) {
                if ($indicesOcupados -notcontains $i) { 
                    $sobraCount++ 
                    $caracteresSobra += $pwd[$i]
                }
            }
            $scoreFinal = $termosEncontrados.Count + $sobraCount

            if ($scoreFinal -ge 5) {
                $statusTxt = "Aceita"
                if ($termosEncontrados.Count -gt 0) {
                    $motivoTxt = "Drible: Contém termo banido, mas a sobra de $sobraCount caracteres limpos salvou o score."
                } else {
                    $motivoTxt = "OK (Totalmente limpa de termos conhecidos)"
                }
            } else {
                $statusTxt = "Rejeitada"
                if ($termosEncontrados.Count -gt 0) {
                    $motivoTxt = "Entra ID: Score $scoreFinal < 5 (Termos anulados e sobra insuficiente)."
                } else {
                    $motivoTxt = "Entra ID: Palavra muito curta ou incompleta para gerar score mínimo."
                }
            }

            $termosTexto = if ($termosEncontrados.Count -eq 0) { "-" } else { $termosEncontrados -join ", " }

            $null = $resultados.Add([PSCustomObject]@{
                Senha               = [string]$pwd
                Score               = [string]$scoreFinal
                TermosIdentificados = [string]$termosTexto
                Status              = $statusTxt
                Motivo              = $motivoTxt
                SobraText           = [string]($caracteresSobra -join "")
            })
        } else {
            $null = $resultados.Add([PSCustomObject]@{ 
                Senha               = [string]$pwd 
                Score               = "0" 
                TermosIdentificados = "-" 
                Status              = "Rejeitada" 
                Motivo              = $motivoErroGPO
                SobraText           = ""
            })
        }
    }
    return $resultados
}

# --- INTERFACE GRÁFICA PRINCIPAL ---
$form = New-Object System.Windows.Forms.Form
$form.Text = "Check Entra ID Password Protection"
$form.Size = New-Object System.Drawing.Size(1020, 720)
$form.StartPosition = "CenterScreen"

$tabControl = New-Object System.Windows.Forms.TabControl
$tabControl.Dock = "Fill"
$form.Controls.Add($tabControl)

# --- ABA 1: SETUP ---
$tabSetup = New-Object System.Windows.Forms.TabPage
$tabSetup.Text = "Configuração e Setup"
$tabControl.Controls.Add($tabSetup)

$layoutSetup = New-Object System.Windows.Forms.TableLayoutPanel
$layoutSetup.Dock = "Fill"
$layoutSetup.RowCount = 4
$layoutSetup.ColumnCount = 3
$layoutSetup.Padding = New-Object System.Windows.Forms.Padding(15)
$layoutSetup.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 33.33))) | Out-Null
$layoutSetup.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 33.33))) | Out-Null
$layoutSetup.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 33.34))) | Out-Null
$tabSetup.Controls.Add($layoutSetup)

$lblAdStatus = New-Object System.Windows.Forms.Label
$lblAdStatus.Text = $adPolicySummary
$lblAdStatus.AutoSize = $true
$lblAdStatus.ForeColor = [System.Drawing.Color]::DarkBlue
$lblAdStatus.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Italic)
$layoutSetup.Controls.Add($lblAdStatus, 0, 0)
$layoutSetup.SetColumnSpan($lblAdStatus, 3)

$lblTerms = New-Object System.Windows.Forms.Label
$lblTerms.Text = "1. Termos Customizados (termos.txt)"
$lblTerms.AutoSize = $true
$lblTerms.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$layoutSetup.Controls.Add($lblTerms, 0, 1)

$lblPass = New-Object System.Windows.Forms.Label
$lblPass.Text = "2. Senhas para Validação (senhas.txt)"
$lblPass.AutoSize = $true
$lblPass.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$layoutSetup.Controls.Add($lblPass, 1, 1)

$lblGlobalInfo = New-Object System.Windows.Forms.Label
$lblGlobalInfo.Text = "3. Banidas Globais (config.json)"
$lblGlobalInfo.AutoSize = $true
$lblGlobalInfo.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$layoutSetup.Controls.Add($lblGlobalInfo, 2, 1)

$txtTermsContent = New-Object System.Windows.Forms.TextBox
$txtTermsContent.Multiline = $true
$txtTermsContent.ScrollBars = "Vertical"
$txtTermsContent.Height = 220
$txtTermsContent.Dock = "Fill"
if (Test-Path $config.PathTerms) { $txtTermsContent.Text = (Get-Content $config.PathTerms) -join "`r`n" }
$layoutSetup.Controls.Add($txtTermsContent, 0, 2)

$txtPassContent = New-Object System.Windows.Forms.TextBox
$txtPassContent.Multiline = $true
$txtPassContent.ScrollBars = "Vertical"
$txtPassContent.Height = 220
$txtPassContent.Dock = "Fill"
if (Test-Path $config.PathPasswords) { $txtPassContent.Text = (Get-Content $config.PathPasswords) -join "`r`n" }
$layoutSetup.Controls.Add($txtPassContent, 1, 2)

$txtGlobalInfoBox = New-Object System.Windows.Forms.TextBox
$txtGlobalInfoBox.Multiline = $true
$txtGlobalInfoBox.ScrollBars = "Vertical"
$txtGlobalInfoBox.Height = 220
$txtGlobalInfoBox.Dock = "Fill"
$txtGlobalInfoBox.Text = $config.GlobalTerms -join "`r`n"
$layoutSetup.Controls.Add($txtGlobalInfoBox, 2, 2)

# Painel Inferior de Ações da Guia Setup
$panelSetupAction = New-Object System.Windows.Forms.Panel
$panelSetupAction.Height = 55
$panelSetupAction.Padding = New-Object System.Windows.Forms.Padding(10, 5, 15, 5)
$panelSetupAction.Dock = "Bottom"
$tabSetup.Controls.Add($panelSetupAction)

# ESTILIZAÇÃO DO BOTÃO SALVAR (Verde)
$btnSaveSetup = New-Object System.Windows.Forms.Button
$btnSaveSetup.Text = "Salvar Dados de Entrada"
$btnSaveSetup.Height = 35
$btnSaveSetup.Width = 200
$btnSaveSetup.Location = New-Object System.Drawing.Point(15, 10)
$btnSaveSetup.BackColor = [System.Drawing.Color]::FromArgb(46, 125, 50)
$btnSaveSetup.ForeColor = [System.Drawing.Color]::White
$btnSaveSetup.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$btnSaveSetup.FlatStyle = "Flat"
$btnSaveSetup.FlatAppearance.BorderSize = 0
$panelSetupAction.Controls.Add($btnSaveSetup)

# ESTILIZAÇÃO DO BOTÃO SAIR DA GUIA 1 (Vermelho)
$btnExitSetup = New-Object System.Windows.Forms.Button
$btnExitSetup.Text = "Sair"
$btnExitSetup.Height = 35
$btnExitSetup.Width = 120
$btnExitSetup.Dock = "Right"
$btnExitSetup.BackColor = [System.Drawing.Color]::FromArgb(211, 47, 47)
$btnExitSetup.ForeColor = [System.Drawing.Color]::White
$btnExitSetup.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$btnExitSetup.FlatStyle = "Flat"
$btnExitSetup.FlatAppearance.BorderSize = 0
$panelSetupAction.Controls.Add($btnExitSetup)

$btnSaveSetup.Add_Click({
    try {
        $termsArr = $txtTermsContent.Text -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { ![string]::IsNullOrWhiteSpace($_) }
        $passArr = $txtPassContent.Text -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { ![string]::IsNullOrWhiteSpace($_) }
        $globalArr = $txtGlobalInfoBox.Text -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { ![string]::IsNullOrWhiteSpace($_) }

        $termsArr | Out-File $config.PathTerms -Encoding utf8 -Force
        $passArr | Out-File $config.PathPasswords -Encoding utf8 -Force
        $config.GlobalTerms = $globalArr
        $config | ConvertTo-Json -Depth 4 | Out-File $configFile -Encoding utf8 -Force
        [System.Windows.Forms.MessageBox]::Show("Configurações salvas com sucesso!", "Sucesso", "OK", "Information")
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Erro ao salvar: $_", "Erro", "OK", "Error")
    }
})

$btnExitSetup.Add_Click({ $form.Close() })

# --- ABA 2: PAINEL DE ANÁLISE COMPLETO ---
$tabAnalysis = New-Object System.Windows.Forms.TabPage
$tabAnalysis.Text = "Painel de Análise e Recomendações"
$tabControl.Controls.Add($tabAnalysis)

# ESTILIZAÇÃO DO BOTÃO PROCESSAR (Azul)
$btnRun = New-Object System.Windows.Forms.Button
$btnRun.Text = "Processar Validação"
$btnRun.Size = New-Object System.Drawing.Size(180, 40)
$btnRun.Location = New-Object System.Drawing.Point(15, 15)
$btnRun.BackColor = [System.Drawing.Color]::FromArgb(2, 85, 139)
$btnRun.ForeColor = [System.Drawing.Color]::White
$btnRun.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$btnRun.FlatStyle = "Flat"
$btnRun.FlatAppearance.BorderSize = 0
$tabAnalysis.Controls.Add($btnRun)

# ESTILIZAÇÃO DO BOTÃO REPORT (Cinza Escuro)
$btnReport = New-Object System.Windows.Forms.Button
$btnReport.Text = "Gerar Report Executivo"
$btnReport.Size = New-Object System.Drawing.Size(180, 40)
$btnReport.Location = New-Object System.Drawing.Point(210, 15)
$btnReport.BackColor = [System.Drawing.Color]::FromArgb(69, 90, 100)
$btnReport.ForeColor = [System.Drawing.Color]::White
$btnReport.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$btnReport.FlatStyle = "Flat"
$btnReport.FlatAppearance.BorderSize = 0
$tabAnalysis.Controls.Add($btnReport)

# ESTILIZAÇÃO DO BOTÃO SAIR DA GUIA 2 (Vermelho)
$btnExitAnalysis = New-Object System.Windows.Forms.Button
$btnExitAnalysis.Text = "Sair"
$btnExitAnalysis.Size = New-Object System.Drawing.Size(120, 40)
$btnExitAnalysis.Location = New-Object System.Drawing.Point(405, 15)
$btnExitAnalysis.BackColor = [System.Drawing.Color]::FromArgb(211, 47, 47)
$btnExitAnalysis.ForeColor = [System.Drawing.Color]::White
$btnExitAnalysis.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$btnExitAnalysis.FlatStyle = "Flat"
$btnExitAnalysis.FlatAppearance.BorderSize = 0
$tabAnalysis.Controls.Add($btnExitAnalysis)

# DataGridView
$dataGridView = New-Object System.Windows.Forms.DataGridView
$dataGridView.Location = New-Object System.Drawing.Point(15, 75)
$dataGridView.Size = New-Object System.Drawing.Size(970, 260)
$dataGridView.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
$dataGridView.AllowUserToAddRows = $false
$dataGridView.ReadOnly = $true
$dataGridView.SelectionMode = "FullRowSelect"
$dataGridView.RowHeadersVisible = $false
$dataGridView.BackgroundColor = [System.Drawing.Color]::White
$dataGridView.BorderStyle = "FixedSingle"
$tabAnalysis.Controls.Add($dataGridView)

# Bloco de Texto de Recomendações Dinâmicas
$lblRecTitle = New-Object System.Windows.Forms.Label
$lblRecTitle.Text = "Análise Prática da Senha Selecionada:"
$lblRecTitle.Location = New-Object System.Drawing.Point(15, 345)
$lblRecTitle.AutoSize = $true
$lblRecTitle.Font = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
$tabAnalysis.Controls.Add($lblRecTitle)

$txtRecommendations = New-Object System.Windows.Forms.TextBox
$txtRecommendations.Location = New-Object System.Drawing.Point(15, 370)
$txtRecommendations.Size = New-Object System.Drawing.Size(970, 260)
$txtRecommendations.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Bottom
$txtRecommendations.Multiline = $true
$txtRecommendations.Font = New-Object System.Drawing.Font("Consolas", 10)
$txtRecommendations.BackColor = [System.Drawing.Color]::FromArgb(240, 244, 248)
$txtRecommendations.ReadOnly = $true
$tabAnalysis.Controls.Add($txtRecommendations)

$script:UltimosResultados = @()

# --- EVENTO DE SELEÇÃO DINÂMICA DA TABELA ---
$dataGridView.Add_SelectionChanged({
    if ($dataGridView.SelectedRows.Count -eq 0) { 
        $txtRecommendations.Text = "Selecione uma senha na tabela acima para ver as recomendações técnicas dedicadas."
        return 
    }
    
    $selectedRow = $dataGridView.SelectedRows[0]
    $senhaFocada = $selectedRow.Cells["Senha"].Value
    
    $dadosOriginais = $script:UltimosResultados | Where-Object { $_.Senha -eq $senhaFocada } | Select-Object -First 1
    if ($null -eq $dadosOriginais) { return }

    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine("ANÁLISE INDIVIDUAL DA CREDENCIAL: '$senhaFocada'")
    $null = $sb.AppendLine("------------------------------------------------------------------------------------------")
    $null = $sb.AppendLine("Status Final      : $($dadosOriginais.Status.ToUpper())")
    $null = $sb.AppendLine("Score Calculado   : $($dadosOriginais.Score) pontos")
    $null = $sb.AppendLine("Termos Mapeados   : $($dadosOriginais.TermosIdentificados)")
    $null = $sb.AppendLine("Causa da Decisão  : $($dadosOriginais.Motivo)")
    
    if ($dadosOriginais.Status -eq "Aceita" -and $dadosOriginais.TermosIdentificados -ne "-") {
        $null = $sb.AppendLine("Mecânica do Drible: O sistema identificou o termo banido, mas a string '$($dadosOriginais.SobraText)'")
        $null = $sb.AppendLine("                    ($($dadosOriginais.SobraText.Length) caracteres) atuou como 'coringa' gerando score suficiente.")
    }
    $null = $sb.AppendLine("------------------------------------------------------------------------------------------")
    $null = $sb.AppendLine("RECOMENDAÇÃO E REMEDIAÇÃO RECOMENDADA:")
    
    if ($dadosOriginais.Motivo -match "GPO Local") {
        $null = $sb.AppendLine("-> Ação na Camada de GPO AD:")
        $null = $sb.AppendLine("   Esta senha foi barrada antes de chegar na nuvem. Mantenha os critérios de tamanho mínimo")
        $null = $sb.AppendLine("   (Atualmente: $script:GpoMinLength caracteres) e complexidade ativos na política do domínio.")
    } 
    elseif ($dadosOriginais.Status -eq "Aceita") {
        $null = $sb.AppendLine("-> Ação 1 (Azure Portal): Incluir a string '$($dadosOriginais.SobraText)' ou termos derivados")
        $null = $sb.AppendLine("   na sua 'Custom Banned Password List' no Entra ID.")
        $null = $sb.AppendLine("-> Ação 2 (GPO do AD)   : Avaliar a expansão do tamanho mínimo de senha de $script:GpoMinLength para 14 caracteres.")
        $null = $sb.AppendLine("   Isso quebraria o drible de estruturas híbridas curtas por padrão.")
    } 
    else {
        $null = $sb.AppendLine("-> Eficácia Comprovada:")
        $null = $sb.AppendLine("   O algoritmo do Entra ID cumpriu o esperado. Os termos foram devidamente neutralizados")
        $null = $sb.AppendLine("   e os caracteres restantes não somaram score suficiente para aprovação.")
    }

    $txtRecommendations.Text = $sb.ToString()
})

$btnRun.Add_Click({
    $linhasTermos = $txtTermsContent.Text -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { ![string]::IsNullOrWhiteSpace($_) }
    $linhasSenhas = $txtPassContent.Text -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { ![string]::IsNullOrWhiteSpace($_) }
    
    if ($linhasSenhas.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Adicione senhas no Setup primeiro.", "Aviso", "OK", "Warning")
        return
    }

    $script:UltimosResultados = Invoke-EntraIdAnalysis -ListaSenhasRaw $linhasSenhas -ListaTermosRaw $linhasTermos

    $dt = New-Object System.Data.DataTable
    $null = $dt.Columns.Add("Senha", [string])
    $null = $dt.Columns.Add("Status", [string])
    $null = $dt.Columns.Add("Score", [string])
    $null = $dt.Columns.Add("Termos Identificados", [string])
    $null = $dt.Columns.Add("Causa da Approvação / Rejeição", [string])

    foreach ($res in $script:UltimosResultados) {
        $row = $dt.NewRow()
        $row["Senha"] = $res.Senha
        $row["Status"] = $res.Status
        $row["Score"] = $res.Score
        $row["Termos Identificados"] = $res.TermosIdentificados
        $row["Causa da Approvação / Rejeição"] = $res.Motivo
        $dt.Rows.Add($row)
    }

    $dataGridView.DataSource = $null
    $dataGridView.DataSource = $dt

    $dataGridView.Columns["Senha"].Width = 180
    $dataGridView.Columns["Status"].Width = 90
    $dataGridView.Columns["Score"].Width = 50
    $dataGridView.Columns["Termos Identificados"].Width = 160
    $dataGridView.Columns["Causa da Approvação / Rejeição"].AutoSizeMode = "Fill"

    for ($i = 0; $i -lt $dataGridView.Rows.Count; $i++) {
        if ($dataGridView.Rows[$i].Cells["Status"].Value -eq "Aceita") {
            $dataGridView.Rows[$i].DefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(232, 247, 232)
        } else {
            $dataGridView.Rows[$i].DefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(255, 238, 238)
        }
    }
    
    if ($dataGridView.Rows.Count -gt 0) {
        $dataGridView.Rows[0].Selected = $true
    }
})

$btnReport.Add_Click({
    if ($script:UltimosResultados.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Processe a validação antes de exportar.", "Aviso", "OK", "Warning")
        return
    }

    $htmlPath = Join-Path $ScriptFolder "Relatorio-Auditoria-EntraID.html"
    $htmlBuilder = New-Object System.Text.StringBuilder
    $null = $htmlBuilder.AppendLine("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Relatório Executivo de Auditoria de Senhas</title>")
    $null = $htmlBuilder.AppendLine("<style>")
    $null = $htmlBuilder.AppendLine("body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 35px; background-color: #f4f6f9; color: #333; }")
    $null = $htmlBuilder.AppendLine(".container { background: #fff; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.06); }")
    $null = $htmlBuilder.AppendLine("h1, h2, h3 { color: #02558B; margin-top: 0; }")
    $null = $htmlBuilder.AppendLine("h2 { border-bottom: 2px solid #02558B; padding-bottom: 6px; margin-top: 30px; font-size: 18px; }")
    $null = $htmlBuilder.AppendLine("table { width: 100%; border-collapse: collapse; margin-top: 15px; font-size: 13px; }")
    $null = $htmlBuilder.AppendLine("th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #e0e0e0; }")
    $null = $htmlBuilder.AppendLine("th { background-color: #02558B; color: white; text-transform: uppercase; font-size: 12px; }")
    $null = $htmlBuilder.AppendLine(".row-aceita { background-color: #edf7ed; }")
    $null = $htmlBuilder.AppendLine(".row-rejeitada { background-color: #fdf2f2; }")
    $null = $htmlBuilder.AppendLine(".badge { padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 11px; display: inline-block; }")
    $null = $htmlBuilder.AppendLine(".badge-aceita { background-color: #2e7d32; color: white; }")
    $null = $htmlBuilder.AppendLine(".badge-rejeitada { background-color: #c62828; color: white; }")
    $null = $htmlBuilder.AppendLine(".rec-box { background-color: #f7f9fc; border-left: 4px solid #02558B; padding: 15px; margin-bottom: 15px; border-radius: 0 4px 4px 0; }")
    $null = $htmlBuilder.AppendLine(".rec-title { font-weight: bold; color: #02558B; margin-bottom: 5px; }")
    $null = $htmlBuilder.AppendLine("</style></head><body><div class='container'>")
    
    $null = $htmlBuilder.AppendLine("<h1>Relatório Executivo de Auditoria de Senhas</h1>")
    $null = $htmlBuilder.AppendLine("<p><strong>Contexto:</strong> Avaliação de aderência combinada (GPO Active Directory + Filtro Entra ID Password Protection)<br>")
    $null = $htmlBuilder.AppendLine("<strong>Gerado em:</strong> $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')</p>")
    
    $null = $htmlBuilder.AppendLine("<h2>1. Tabela de Resumo: Resultados da Simulação</h2>")
    $null = $htmlBuilder.AppendLine("<table><tr><th>Senha</th><th>Status</th><th>Score</th><th>Termos Identificados</th><th>Causa da Aprovação/Rejeição</th></tr>")

    foreach ($res in $script:UltimosResultados) {
        $classeLinha = if ($res.Status -eq "Aceita") { "row-aceita" } else { "row-rejeitada" }
        $classeBadge = if ($res.Status -eq "Aceita") { "badge badge-aceita" } else { "badge badge-rejeitada" }
        
        $null = $htmlBuilder.AppendLine("<tr class='$classeLinha'>")
        $null = $htmlBuilder.AppendLine("<td><strong>$([System.Net.WebUtility]::HtmlEncode($res.Senha))</strong></td>")
        $null = $htmlBuilder.AppendLine("<td><span class='$classeBadge'>$($res.Status)</span></td>")
        $null = $htmlBuilder.AppendLine("<td style='text-align:center; font-weight:bold;'>$($res.Score)</td>")
        $null = $htmlBuilder.AppendLine("<td>$([System.Net.WebUtility]::HtmlEncode($res.TermosIdentificados))</td>")
        $null = $htmlBuilder.AppendLine("<td>$([System.Net.WebUtility]::HtmlEncode($res.Motivo))</td>")
        $null = $htmlBuilder.AppendLine("</tr>")
    }
    $null = $htmlBuilder.AppendLine("</table>")

    $null = $htmlBuilder.AppendLine("<h2>2. Justificativa Técnico do 'Drible'</h2>")
    $null = $htmlBuilder.AppendLine("<p>Usuários costumam injetar palavras corporativas comuns ou termos geográficos que possuem alta contagem de caracteres válidos e que <em>ainda não foram listados como banidos</em> no Azure. Ao adicionar essas strings limpas ao lado de uma palavra proibida (como o ano atual ou nomes de sistemas), a pontuação de caracteres únicos/sobras supera o limite do corte, forçando a aprovação estrutural no Entra ID.</p>")

    $null = $htmlBuilder.AppendLine("<h2>3. Plano de Recomendações e Remediação Geral</h2>")
    $null = $htmlBuilder.AppendLine("<div class='rec-box'><div class='rec-title'>Recomendação 1: Atualização da Custom Banned Password List</div>")
    $null = $htmlBuilder.AppendLine("<p><strong>Ação:</strong> Adicionar termos comuns mapeados como 'Brasil', siglas de filiais ou da empresa no Portal Administrativo do Entra ID.<br><strong>Resultado:</strong> Reduz imediatamente o score de tentativas híbridas combinadas.</p></div>")

    $null = $htmlBuilder.AppendLine("<div class='rec-box'><div class='rec-title'>Recomendação 2: Alinhamento Estrutural da GPO Local</div>")
    $null = $htmlBuilder.AppendLine("<p><strong>Ação:</strong> Avaliar a expansão do tamanho mínimo configurado na GPO de $script:GpoMinLength para 14 caracteres.<br><strong>Impacto:</strong> Bloqueia senhas curtas oportunistas na camada inicial do ecossistema local.</p></div>")

    $null = $htmlBuilder.AppendLine("</div></body></html>")
    
    try {
        $htmlBuilder.ToString() | Out-File $htmlPath -Encoding utf8 -Force
        Start-Process $htmlPath
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Falha ao abrir relatório: $_", "Erro", "OK", "Error")
    }
})

$btnExitAnalysis.Add_Click({ $form.Close() })
$form.ShowDialog() | Out-Null
