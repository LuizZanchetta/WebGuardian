<#
.SYNOPSIS
  WebGuardian — monitora acesso indevido no Windows e ISOLA (de forma reversível)
  até você decidir o que fazer junto com o Windows Defender.

.DESCRIPTION
  O que ele vigia:
    - Tentativas de logon com falha em série (força bruta)        -> bloqueia o IP no firewall
    - Logon remoto (RDP / rede) vindo de IP externo                -> bloqueia o IP no firewall
    - Criação de usuário novo                                      -> desativa o usuário
    - Usuário adicionado ao grupo Administradores                  -> remove do grupo
    - Serviço novo instalado (suspeito)                            -> para e desativa o serviço
    - Tarefa agendada nova (suspeita)                              -> desativa a tarefa
    - Entrada nova de inicialização (Run) suspeita                 -> remove (guarda backup)
    - Processo sem assinatura, rodando de pasta suspeita,
      conectado à internet                                         -> SUSPENDE o processo + bloqueia no firewall
    - Defender desligado, ameaça detectada, log de segurança apagado -> alerta

  Nada é apagado sem você mandar. Tudo vai para a quarentena e você decide
  no PAINEL (HTML no navegador): Liberar (era seguro) ou Apagar ameaça.

.EXAMPLE
  .\WebGuardian.ps1                      # instala (pede Administrador sozinho)
  .\WebGuardian.ps1 -Painel              # abre o painel no navegador
  .\WebGuardian.ps1 -Monitorar           # roda o monitor nesta janela
  .\WebGuardian.ps1 -Status              # lista a quarentena no terminal
  .\WebGuardian.ps1 -Liberar 3           # desfaz o isolamento do item 3
  .\WebGuardian.ps1 -Apagar 3            # elimina a ameaça do item 3
  .\WebGuardian.ps1 -IsolarRede          # EMERGÊNCIA: desliga todas as placas de rede
  .\WebGuardian.ps1 -RestaurarRede       # religa as placas de rede
  .\WebGuardian.ps1 -Atualizar           # aplica uma versão nova (guarda backup da anterior)
  .\WebGuardian.ps1 -Desinstalar         # remove a inicialização automática (pede a senha do dono)
  .\WebGuardian.ps1 -Verificar           # confere se esta cópia é a versão oficial (sem Administrador)

.NOTES
  VERSÃO OFICIAL - fonte oficial: https://github.com/LuizZanchetta/WebGuardian
  Assinatura digital oficial (impressão digital): WG-D0C5-ACA9-5777-6D53-ED11
  Antes de instalar, confira a cópia com "VERIFICAR AUTENTICIDADE.bat". Cópias baixadas de
  outros lugares podem ter sido alteradas para fazer mal ao seu PC.
#>
[CmdletBinding(DefaultParameterSetName = 'Instalar')]
param(
    [Parameter(ParameterSetName = 'Monitorar')][switch]$Monitorar,
    [Parameter(ParameterSetName = 'Painel')][switch]$Painel,
    [Parameter(ParameterSetName = 'Menu')][switch]$Menu,
    [Parameter(ParameterSetName = 'Status')][switch]$Status,
    [Parameter(ParameterSetName = 'Liberar', Mandatory)][string]$Liberar,
    [Parameter(ParameterSetName = 'Apagar', Mandatory)][string]$Apagar,
    [Parameter(ParameterSetName = 'Confirmar', Mandatory)][string]$Confirmar,
    [Parameter(ParameterSetName = 'IsolarRede')][switch]$IsolarRede,
    [Parameter(ParameterSetName = 'RestaurarRede')][switch]$RestaurarRede,
    [Parameter(ParameterSetName = 'Instalar')][switch]$Instalar,
    [Parameter(ParameterSetName = 'Desinstalar')][switch]$Desinstalar,
    [Parameter(ParameterSetName = 'Atualizar')][switch]$Atualizar,
    [Parameter(ParameterSetName = 'Verificar')][switch]$Verificar,

    [Parameter(ParameterSetName = 'Monitorar')][int]$IntervaloSegundos = 15,
    # Só alerta, não isola nada (útil nos primeiros dias para ver falsos positivos)
    [Parameter(ParameterSetName = 'Monitorar')][switch]$SomenteAlertar
)

$ErrorActionPreference = 'Continue'
$VersaoGuardiao = '2.3.0'   # 2.3.0: contexto do programa (um "Fui eu" vale para o pacote inteiro; só avisa arquivo com menos de 70% de confiança); 2.2.0: verificação própria com a base do antivírus (AMSI), compactados (zip; rar/7z/cab e senha pelo WinRAR), tipo pelo conteúdo, grandes no começo e no fim; agente roda e confere verificações; confirmações no Windows para reiniciar/limpar e pausa contra pedidos em série · 2.1.1: ícone flutuante do agente no painel · 2.1.0: agente do painel (local, por regras, sem internet) com conversa que entende o contexto; sem janela preta ao ligar (B1); teclado pelo modelo (B2); caminhos de driver (B3)
                            # 2.0.0: painel novo; confirmação do Windows para ações sensíveis; atualização conferida pela cópia
                            #        instalada; proxy/hosts/DNS/RDP/firewall; extensões; USB; aviso de versão; relatório; confiáveis
                            # 1.9.1: detecção de conexões: portas dos fundos, tentativas de conexão, número de processo
                            #        reaproveitado, programa trocado; sem alarme falso com rede de casa/VPN
                            # 1.9.0: ameaças detectadas pelo Defender na aba Decisões (liberar ou apagar)
                            # 1.8.2: verificação pelo antivírus ativo (AMSI): downloads e verificações rápida/completa
                            #        com Avast/AVG/Kaspersky... sem abrir a tela deles; verificação rápida automática diária
                            # 1.8.1: compatível com outros antivírus (Avast, AVG, Norton...): sem alarme falso de
                            #        "Defender desligado", downloads conferidos pelo antivírus ativo
                            # 1.8.0: primeira versão pública: assinatura digital oficial + conferência de autenticidade
                            #        (na instalação, na atualização e a cada 10 min nos arquivos instalados)
                            # 1.7.1: atividade por sessão (arquivada a cada PC ligado) + registro de entradas no Windows;
                            #        limpar lista de ameaças detectadas e de histórico
                            # 1.7.0: nome WebGuardian; regras contra golpes em downloads + quarentena de arquivos;
                            #        base do Defender sempre atualizada; limpar lista de downloads; proteções extras
                            # 1.6.1: verifica todo download (inclusive instaladores); % das verificações;
                            #        painel em abas + emergência no teclado; app compilado na instalação
                            # 1.6.0: app WebGuardian.exe (janela própria, entrada por código de uso único)
                            # 1.5.0: classificador por assinatura digital (menos alarmes falsos) + atualizador

# ===================== AUTENTICIDADE: versão oficial assinada =====================
# Cada versão oficial traz ASSINATURA\manifesto.json (o SHA-256 de cada arquivo) e ASSINATURA\manifesto.sig
# (assinatura digital RSA-3072 do manifesto). Só quem tem a chave PRIVADA oficial consegue assinar, e ela
# nunca é publicada. A chave PÚBLICA abaixo confere: se um único caractere de qualquer arquivo mudar, a
# conferência acusa. Se alguém trocar a chave para assinar uma cópia falsa, a IMPRESSÃO DIGITAL muda e
# deixa de bater com a publicada na página oficial.
$FonteOficial = 'https://github.com/LuizZanchetta/WebGuardian'
$ChavePublicaOficial = '<RSAKeyValue><Modulus>19puAGxzdUppr2DZy93JLUAm/eCjVMxpfqWjb82ODNVTYJCuoJNFPPGfU2lQScv0xkW4Ix2HUrHq3jDPqKQ2lrwAvhf8ALLicns8qY0sKpvs04n2bf2PEvsxFLg1HjfPvSMXbuQAYc0Ca2IudLeyB5YYIb9I6mVNPKzwUQ8+D0FX1Nc9OWnSMJTNaRhPLB4kAwsIXTKI2IL4QR4AVWgnZIqbslXYTEX7MUZv2QQ1K4LyIztLgU0ksRjO0Kpx9dKODlPB0AIIyhiPedg+FDmeTQQW3Dg3O6J4+qy9XXPmdY9KsUVG0eP7qW8iDR4mQ9PmGu7Jvqp13PWgZLhfi4Quy0E9DSyECvPF4vpKOCHmBLOGzmCO+asy4FOZnujU8iIpETPZWVVxsc7sE+ixSMkyVW+Kr43Bu2krnqRQqJdILbadsLnACIZKZ0Vj8BO6LfqpoMDtRW644UAKa26klQ4f2TtIsOXorE/wTh7EBms1VM8qY2dFaMHA8GHr/KXwobjN</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>'   # impressão digital: WG-D0C5-ACA9-5777-6D53-ED11
$ExtTexto = @('.ps1', '.html', '.bat', '.cs', '.manifest', '.md', '.json', '.txt')

function Get-BytesCanonicos([byte[]]$Bytes) {
    # CRLF vira LF: o Git pode trocar uma quebra de linha pela outra ao baixar, sem mudar o conteúdo
    $l1 = [Text.Encoding]::GetEncoding(28591)   # 1 byte = 1 caractere (não altera nenhum outro byte)
    return , $l1.GetBytes($l1.GetString($Bytes).Replace("`r`n", "`n"))
}
function Get-HashWG([string]$Caminho) {
    $b = [IO.File]::ReadAllBytes($Caminho)
    if ($ExtTexto -contains [IO.Path]::GetExtension($Caminho).ToLower()) { $b = Get-BytesCanonicos $b }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($b)) -replace '-', '').ToLower() } finally { $sha.Dispose() }
}
function Get-ImpressaoDigital([string]$ChaveXml) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $h = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($ChaveXml))) -replace '-', '').Substring(0, 20)
    $sha.Dispose()
    return 'WG-' + ((0..4 | ForEach-Object { $h.Substring($_ * 4, 4) }) -join '-')
}
function Test-Autenticidade([string]$DirAssinatura, [string]$Raiz, [hashtable]$Mapa = $null, [string]$Nome = 'manifesto') {
    # $Mapa (arquivos instalados): nome no manifesto -> caminho real. Sem $Mapa: confere a pasta $Raiz inteira.
    # $Nome: 'manifesto' (o WebGuardian) ou 'vigia' (o Vigia, num manifesto à parte com a mesma chave)
    $r = [ordered]@{ estado = 'sem-assinatura'; versao = ''; assinadoEm = ''; fonte = $FonteOficial
                     impressao = (Get-ImpressaoDigital $ChavePublicaOficial); problemas = @(); conferidos = 0; arquivos = $null }
    $arqM = Join-Path $DirAssinatura "$Nome.json"; $arqS = Join-Path $DirAssinatura "$Nome.sig"
    if (-not (Test-Path -LiteralPath $arqM) -or -not (Test-Path -LiteralPath $arqS)) {
        $r.problemas = @('Sem a assinatura oficial (falta a pasta ASSINATURA)'); return [pscustomobject]$r
    }
    $ok = $false
    try {
        $bytesM = Get-BytesCanonicos ([IO.File]::ReadAllBytes($arqM))
        $sig = [Convert]::FromBase64String(([IO.File]::ReadAllText($arqS)).Trim())
        $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
        $rsa.PersistKeyInCsp = $false
        $rsa.FromXmlString($ChavePublicaOficial)
        $ok = $rsa.VerifyData($bytesM, 'SHA256', $sig)
        $rsa.Dispose()
    } catch { $ok = $false }
    if (-not $ok) {
        $r.estado = 'assinatura-invalida'
        $r.problemas = @('A assinatura nao confere com a chave oficial: o manifesto foi alterado ou assinado por outra pessoa')
        return [pscustomobject]$r
    }
    $man = [Text.Encoding]::UTF8.GetString($bytesM).TrimStart([char]0xFEFF) | ConvertFrom-Json
    $r.versao = "$($man.versao)"; $r.assinadoEm = "$($man.assinadoEm)"; $r.arquivos = $man.arquivos
    $probs = New-Object System.Collections.Generic.List[string]
    $nomes = @($man.arquivos.PSObject.Properties | ForEach-Object Name)
    if ($Nome -eq 'manifesto' -and $nomes -notcontains 'WebGuardian.ps1') { $probs.Add('Manifesto sem o WebGuardian.ps1') }
    if ($Nome -eq 'vigia' -and "$($man.produto)" -ne 'WebGuardian Vigia') { $probs.Add('Manifesto do Vigia com produto errado') }
    foreach ($p in $man.arquivos.PSObject.Properties) {
        if ($Mapa) { if (-not $Mapa.ContainsKey($p.Name)) { continue }; $cam = $Mapa[$p.Name] }
        else { $cam = Join-Path $Raiz ($p.Name -replace '/', '\') }
        if (-not (Test-Path -LiteralPath $cam)) { $probs.Add("Faltando: $($p.Name)"); continue }
        if ((Get-HashWG $cam) -ne "$($p.Value)") { $probs.Add("Alterado: $($p.Name)") } else { $r.conferidos++ }
    }
    if ($Mapa) { foreach ($k in $Mapa.Keys) { if ($nomes -notcontains $k) { $probs.Add("Sem assinatura: $k") } } }
    $r.problemas = @($probs)
    $r.estado = if ($probs.Count) { 'alterada' } else { 'oficial' }
    return [pscustomobject]$r
}

function Show-Verificacao([string]$Raiz) {
    # VERIFICAR AUTENTICIDADE.bat: confere a pasta baixada ANTES de instalar (não precisa de Administrador)
    $v = Test-Autenticidade (Join-Path $Raiz 'ASSINATURA') $Raiz
    Write-Host ''
    Write-Host '================ WEBGUARDIAN - VERIFICAR AUTENTICIDADE ================' -ForegroundColor Cyan
    Write-Host " Pasta conferida: $Raiz"
    Write-Host ''
    switch ($v.estado) {
        'oficial' {
            Write-Host " RESULTADO: VERSAO OFICIAL $($v.versao) - NENHUM ARQUIVO FOI ALTERADO" -ForegroundColor Green
            Write-Host " $($v.conferidos) arquivos conferidos um por um (SHA-256). Assinada em $($v.assinadoEm)." -ForegroundColor Green
        }
        'alterada'            { Write-Host ' RESULTADO: COPIA ALTERADA - NAO INSTALE' -ForegroundColor Red }
        'assinatura-invalida' { Write-Host ' RESULTADO: ASSINATURA FALSA OU DANIFICADA - NAO INSTALE' -ForegroundColor Red }
        default               { Write-Host ' RESULTADO: SEM ASSINATURA OFICIAL - NAO INSTALE' -ForegroundColor Red }
    }
    foreach ($p in $v.problemas) { Write-Host "   - $p" -ForegroundColor Red }
    # O Vigia faz parte da versão oficial (manifesto à parte, mesma chave)
    if (Test-Path -LiteralPath (Join-Path $Raiz 'vigia\Vigia.ps1')) {
        $mv = @{}; foreach ($n in @('vigia/Vigia.ps1', 'vigia/PAUSAR VIGIA.bat', 'vigia/LIMPAR BLOQUEIOS DO VIGIA.bat')) { $mv[$n] = Join-Path $Raiz ($n -replace '/', '\') }   # roda antes de $NucleoVigia existir
        $vv = Test-Autenticidade (Join-Path $Raiz 'ASSINATURA') $Raiz $mv 'vigia'
        if ($vv.estado -eq 'oficial' -and $vv.versao -eq $v.versao) { Write-Host " WebGuardian Vigia: VERSAO OFICIAL $($vv.versao) - $($vv.conferidos) arquivos conferidos" -ForegroundColor Green }
        else { Write-Host " WebGuardian Vigia: NAO CONFERE ($($vv.estado) $($vv.versao)) - NAO INSTALE" -ForegroundColor Red; foreach ($p in $vv.problemas) { Write-Host "   - $p" -ForegroundColor Red } }
    }
    # Programas a mais na pasta (o WebGuardian.exe é normal: é compilado neste PC na instalação)
    $listados = @('WebGuardian.exe')
    try { $listados += @((Get-Content -LiteralPath (Join-Path $Raiz 'ASSINATURA\manifesto.json') -Raw -Encoding UTF8 | ConvertFrom-Json).arquivos.PSObject.Properties | ForEach-Object Name) } catch { }
    try { $listados += @((Get-Content -LiteralPath (Join-Path $Raiz 'ASSINATURA\vigia.json') -Raw -Encoding UTF8 | ConvertFrom-Json).arquivos.PSObject.Properties | ForEach-Object Name) } catch { }
    $extras = @(Get-ChildItem -LiteralPath $Raiz -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -match '^\.(ps1|psm1|bat|cmd|exe|dll|vbs|js|lnk|scr)$' -and $_.FullName -notmatch '\\\.git\\' } |
                ForEach-Object { $_.FullName.Substring($Raiz.TrimEnd('\').Length + 1) -replace '\\', '/' } |
                Where-Object { $listados -notcontains $_ })
    if ($extras.Count) {
        Write-Host ''
        Write-Host ' Programas na pasta que NAO fazem parte da versao oficial (apague e nao abra):' -ForegroundColor Yellow
        foreach ($e in $extras) { Write-Host "   - $e" -ForegroundColor Yellow }
    }
    Write-Host ''
    Write-Host " Impressao digital desta copia: $($v.impressao)" -ForegroundColor Cyan
    Write-Host " Ela precisa ser IGUAL a publicada na pagina oficial: $FonteOficial" -ForegroundColor Cyan
    Write-Host ' Se for diferente, alguem trocou a chave: a copia NAO e oficial, mesmo que diga OK acima.' -ForegroundColor Cyan
    Write-Host '=======================================================================' -ForegroundColor Cyan
    try { Read-Host 'Pressione Enter para fechar' | Out-Null } catch { }
    return $v
}

if ($PSCmdlet.ParameterSetName -eq 'Verificar') { Show-Verificacao $PSScriptRoot | Out-Null; exit }

# ---------------- Eleva para Administrador automaticamente ----------------
$ehAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $ehAdmin) {
    $argumentos = @('-NoProfile', '-ExecutionPolicy', 'Bypass')
    if ($PSCmdlet.ParameterSetName -eq 'Painel') { $argumentos += @('-WindowStyle', 'Minimized') }
    $argumentos += @('-File', "`"$PSCommandPath`"")
    foreach ($p in $PSBoundParameters.GetEnumerator()) {
        if ($p.Value -is [switch]) { if ($p.Value) { $argumentos += "-$($p.Key)" } }
        else { $argumentos += "-$($p.Key)"; $argumentos += "`"$($p.Value)`"" }
    }
    try { Start-Process powershell.exe -Verb RunAs -ArgumentList $argumentos }
    catch { Write-Host 'E preciso aceitar o aviso de Administrador para o WebGuardian funcionar.' -ForegroundColor Red; Start-Sleep 5 }
    exit
}

# ============================== CONFIGURAÇÃO ==============================
$Pasta          = Join-Path $env:ProgramData 'Guardiao'
$ArqLog         = Join-Path $Pasta 'guardiao.log'
$ArqQuarentena  = Join-Path $Pasta 'quarentena.json'
$ArqRede        = Join-Path $Pasta 'placas_desligadas.json'
$ArqPainel      = Join-Path $Pasta 'painel_ativo.json'
$ArqAmeacasOcultas = Join-Path $Pasta 'ameacas_ocultas_ate.txt'
$DirScript      = $PSScriptRoot
$ModoAtual      = $PSCmdlet.ParameterSetName
$GrupoFirewall  = 'Guardiao'
$NomeTarefa     = 'Guardiao - Monitor de Acesso'

$Config = @{
    LimiteFalhasLogon = 5          # falhas do mesmo IP...
    JanelaFalhasMin   = 10         # ...dentro desta janela (minutos) = bloqueio
    IPsConfiaveis     = @('127.0.0.1', '::1', '-', '')   # adicione IPs seus aqui
    # Trechos de caminho onde programa legítimo raramente roda conectado à internet
    PastasSuspeitas   = @(
        '\AppData\Local\Temp\', '\Windows\Temp\', '\Downloads\', '\Users\Public\',
        '\AppData\Roaming\', '\ProgramData\', '\$Recycle.Bin\', '\Windows\Tasks\'
    )
}
# =========================================================================

if (-not (Test-Path $Pasta)) {
    New-Item -ItemType Directory -Path $Pasta -Force | Out-Null
    # Só Administradores e SYSTEM podem mexer na pasta (evita que um invasor
    # sem privilégio troque o script que roda como administrador)
    icacls $Pasta /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
}

# ------------------------------ Utilidades -------------------------------
function Write-Log([string]$Nivel, [string]$Msg, $Quando = $null) {
    # $Quando: hora real do evento (ex.: entradas no Windows lidas desde que o PC ligou)
    $hora = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'; if ($Quando) { $hora = ([datetime]$Quando).ToString('yyyy-MM-dd HH:mm:ss') }
    $linha = '{0} [{1}] {2}' -f $hora, $Nivel, $Msg
    Add-Content -Path $ArqLog -Value $linha -Encoding UTF8
    $cor = switch ($Nivel) { 'ALERTA' { 'Yellow' } 'ISOLADO' { 'Red' } 'CRITICO' { 'Magenta' } default { 'Gray' } }
    Write-Host $linha -ForegroundColor $cor
    # O agente do painel recebe os alertas (menos os dele mesmo) e analisa no próximo ciclo do monitor
    if ($Nivel -ne 'INFO' -and $null -ne $script:FilaAgente -and -not $Msg.StartsWith('[Agente]')) { [void]$script:FilaAgente.Add(@{ nivel = $Nivel; msg = $Msg; quando = $hora }) }
}

function Test-ControleInteligente {
    # Controle Inteligente de Aplicativos (Smart App Control) LIGADO? Ele só deixa abrir programas com assinatura
    # reconhecida, e o WebGuardian.exe é compilado neste PC (sem assinatura). O WebGuardian coopera: não desliga
    # nada e abre o painel pelo navegador. 1 = ligado; 2 = avaliação (ainda não bloqueia); 0 = desligado.
    try { return ([int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction Stop).VerifiedAndReputablePolicyState -eq 1) } catch { return $false }
}

function Open-PainelNavegador {
    # Abre o painel no navegador padrão como USUÁRIO COMUM (pelo explorer.exe da sessão), com um código de
    # uso único: a chave do painel não fica no histórico do navegador
    if (-not $script:UrlPainel -or -not $script:Porta) {
        # Fora do monitor (instalador/atualizador): pede ao monitor, que já está rodando, que abra o painel
        if ((Test-PainelAtivo -Timeout 3) -and $ArqGatilho) { New-Item -ItemType Directory -Force -Path (Split-Path $ArqGatilho) | Out-Null; New-Item -ItemType File -Force -Path $ArqGatilho | Out-Null; return $true }
        return $false
    }
    foreach ($k in @($script:CodigosApp.Keys)) { if ($script:CodigosApp[$k] -lt (Get-Date)) { $script:CodigosApp.Remove($k) } }
    $cod = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
    $script:CodigosApp[$cod] = (Get-Date).AddSeconds(60)
    Start-Process explorer.exe -ArgumentList "`"http://127.0.0.1:$($script:Porta)/entrar?c=$cod`""
    return $true
}

function Open-Painel {
    # Com o app instalado: abre o WebGuardian.exe como USUÁRIO COMUM (o explorer.exe da sessão
    # é quem inicia), assim a janela do painel nunca herda os poderes de Administrador do monitor.
    $app = Join-Path $Pasta 'app\WebGuardian.exe'
    if ((Test-Path $app) -and -not (Test-ControleInteligente)) {
        Start-Process explorer.exe -ArgumentList "`"$app`""
        # Se o Windows não deixar o app abrir (bloqueio de segurança), abre pelo navegador em vez de não abrir nada
        for ($i = 0; $i -lt 30; $i++) { if (Get-Process WebGuardian -ErrorAction SilentlyContinue) { return }; Start-Sleep -Milliseconds 100 }
        Write-Log 'INFO' 'O app WebGuardian.exe nao abriu (bloqueado pelo Windows?): abrindo a janela do app pelo lancador'
    }
    # Controle Inteligente de Aplicativos ligado (ou o .exe não abriu): a MESMA janela de aplicativo, pelo lançador,
    # aberta pelo explorer da sessão (usuário comum, nunca com os poderes de Administrador do monitor)
    if ($ModoAtual -eq 'Monitorar' -and (Test-Path -LiteralPath $AtalhoLancador)) { Start-Process explorer.exe -ArgumentList "`"$AtalhoLancador`""; return }
    # Último recurso: o navegador padrão
    if (Open-PainelNavegador) { return }
    # Fora do monitor: sobe um painel avulso (o processo atual já é administrador)
    Start-Process powershell.exe -WindowStyle Minimized -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Minimized', '-File', "`"$PSCommandPath`"", '-Painel')
}

$script:Icone = $null
function Initialize-Icone {
    if ($script:Icone) { return }
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $script:Icone = New-Object System.Windows.Forms.NotifyIcon
    $script:Icone.Icon = [System.Drawing.SystemIcons]::Shield
    $script:Icone.Text = 'WebGuardian - clique duas vezes para abrir o painel'
    $script:Icone.Visible = $true
    $script:Icone.add_DoubleClick({ Open-Painel })
    $script:Icone.add_BalloonTipClicked({ Open-Painel })
    $menuCtx = New-Object System.Windows.Forms.ContextMenuStrip
    [void]$menuCtx.Items.Add('Abrir painel', $null, { Open-Painel })
    $script:Icone.ContextMenuStrip = $menuCtx
}
function Show-Alerta([string]$Titulo, [string]$Texto) {
    try {
        Initialize-Icone
        $script:Icone.ShowBalloonTip(15000, $Titulo, "$Texto`n(clique para abrir o painel)", [System.Windows.Forms.ToolTipIcon]::Warning)
        [console]::Beep(1000, 300); [console]::Beep(1400, 300)
    } catch { }
}

function Get-Quarentena {
    if (-not (Test-Path $ArqQuarentena)) { return @() }
    $txt = Get-Content $ArqQuarentena -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($txt)) { return @() }
    # Atenção (PowerShell 5.1): "@(texto | ConvertFrom-Json)" embrulha a lista inteira como UM item.
    # Guardar em variável primeiro e só depois usar @() devolve os itens certos.
    $lista = $txt | ConvertFrom-Json
    return @($lista)
}
function Save-Quarentena($Itens) {
    ConvertTo-Json -InputObject @($Itens) -Depth 6 | Set-Content $ArqQuarentena -Encoding UTF8
}

function Add-Quarentena([string]$Tipo, [string]$Alvo, [string]$Motivo, [hashtable]$Desfazer) {
    $itens = @(Get-Quarentena)
    $id = 1; if ($itens.Count) { $id = ([int]($itens | Measure-Object Id -Maximum).Maximum) + 1 }
    $itens += [pscustomobject]@{
        Id = $id; Tipo = $Tipo; Alvo = $Alvo; Motivo = $Motivo
        Quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); Estado = 'ISOLADO'; Desfazer = $Desfazer
    }
    Save-Quarentena $itens
    Write-Log 'ISOLADO' "#$id [$Tipo] $Alvo - $Motivo"
    Show-Alerta "WebGuardian isolou: $Tipo" "$Alvo`n$Motivo"
}

function Test-Alerta([string]$Tipo, [string]$Alvo, [string]$Motivo) {
    Write-Log 'ALERTA' "[$Tipo] $Alvo - $Motivo"
    Show-Alerta "WebGuardian: $Tipo" "$Alvo`n$Motivo"
}

function Test-IpPrivado([string]$Ip) {
    if ($Config.IPsConfiaveis -contains $Ip) { return $true }
    $Ip = $Ip -replace '^::ffff:', ''   # endereço IPv4 escrito dentro de IPv6 (ex.: ::ffff:192.168.0.20)
    # 100.64.0.0/10: rede compartilhada de operadora/VPN (ex.: Tailscale), não é endereço da internet
    return ($Ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|fe80:|f[cd][0-9a-f]{2}:|0\.0\.0\.0$|::$)')
}

$script:CacheAssinatura = @{}

# ---------------- Programas confiáveis (os que você liberou; editável no painel) ----------------
# Guarda caminho + SHA-256: se o arquivo for trocado por outro no mesmo lugar, a confiança deixa de valer.
# Regra do Luiz (30/11/2026): cada "Fui eu"/Liberar vale no máximo $DiasConfianca dias, e só para arquivo com
# assinatura digital válida ou de fonte conhecida e confiável (o "selo"). Sem selo, vale só para aquela vez:
# na próxima análise o WebGuardian pede a sua avaliação de novo.
$ArqConfiaveis = Join-Path $Pasta 'confiaveis.json'
$DiasConfianca = 30
function Get-SeloConfianca([string]$Caminho) {
    # '' = sem assinatura válida e sem fonte conhecida. Fonte conhecida (sem internet): arquivo do próprio Windows
    # (dono TrustedInstaller) ou instalado na pasta de programas, que só Administradores alteram.
    if (-not $Caminho -or -not (Test-Path -LiteralPath $Caminho -PathType Leaf -ErrorAction SilentlyContinue)) { return '' }
    $ed = Get-Editor $Caminho
    if ($ed -eq 'microsoft') { return 'assinado pela Microsoft' }
    if ($ed -like 'assinado:*') { return "assinado por $($ed.Substring(9))" }
    $c = ''; try { $c = [IO.Path]::GetFullPath($Caminho) } catch { return '' }
    foreach ($s in $Config.PastasSuspeitas) { if ($c -like "*$s*") { return '' } }
    foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($base -and $c.StartsWith("$($base.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase)) { return 'instalado na pasta de programas (so Administradores alteram)' }
    }
    if ($c.StartsWith("$env:SystemRoot\", [StringComparison]::OrdinalIgnoreCase)) {
        try { if ((Get-Acl -LiteralPath $c).Owner -match 'TrustedInstaller') { return 'arquivo do proprio Windows' } } catch { }
    }
    return ''
}
function Get-ValidadeConfiavel($E) {
    # Até quando a confiança vale; $null = vencida (mais de 30 dias) ou sem selo (lista de antes desta regra)
    if (-not $E -or -not "$($E.selo)" -or -not "$($E.ate)") { return $null }
    try { $d = [datetime]::ParseExact("$($E.ate)", 'yyyy-MM-dd HH:mm:ss', $null) } catch { return $null }
    if ($d -le (Get-Date)) { return $null }
    return $d
}
function Get-Confiaveis {
    if (-not (Test-Path $ArqConfiaveis)) { return @() }
    try { $l = Get-Content $ArqConfiaveis -Raw -Encoding UTF8 | ConvertFrom-Json; return @($l | Where-Object { $_ }) } catch { return @() }
}
function Save-Confiaveis($Lista) {
    ConvertTo-Json -InputObject @($Lista) -Depth 3 | Set-Content $ArqConfiaveis -Encoding UTF8
    $script:CacheAssinatura = @{}   # reavalia tudo com a lista nova
}
function Add-Confiavel([string]$Caminho, [string]$Motivo) {
    # Devolve o que aconteceu (texto para a resposta do Liberar), ou '' se o arquivo não existe
    if (-not $Caminho -or -not (Test-Path -LiteralPath $Caminho -PathType Leaf)) { return '' }
    $l = @(Get-Confiaveis | Where-Object { $_.caminho -ne $Caminho })
    $selo = Get-SeloConfianca $Caminho
    if (-not $selo) {
        # Sem assinatura válida nem fonte conhecida: liberado só desta vez (e sai da lista, se estava)
        Save-Confiaveis $l
        Write-Log 'INFO' "Liberado so desta vez (sem assinatura valida nem fonte conhecida): $Caminho. Na proxima analise o WebGuardian pede a sua avaliacao de novo."
        return 'sem assinatura valida nem fonte conhecida: liberado so desta vez (na proxima analise o WebGuardian pede a sua avaliacao de novo)'
    }
    $h = (Get-FileHash -LiteralPath $Caminho -Algorithm SHA256).Hash
    $agora = Get-Date; $ate = $agora.AddDays($DiasConfianca)
    $l += [pscustomobject]@{ caminho = $Caminho; sha256 = $h; desde = $agora.ToString('yyyy-MM-dd HH:mm:ss'); ate = $ate.ToString('yyyy-MM-dd HH:mm:ss'); selo = $selo; motivo = $Motivo }
    Save-Confiaveis $l
    Write-Log 'INFO' "Programa adicionado aos confiaveis por $DiasConfianca dias (ate $($ate.ToString('dd/MM/yyyy')), $selo): $Caminho"
    return "programa adicionado aos confiaveis por $DiasConfianca dias (ate $($ate.ToString('dd/MM/yyyy')); $selo)"
}
$script:ProxLimpezaConfiaveis = [datetime]::MinValue
function Step-ConfiaveisVencidos {
    # A cada hora: tira da lista quem passou de 30 dias. Listas de antes desta regra (sem validade) são conferidas
    # uma vez: com assinatura válida ou fonte conhecida, valem 30 dias contados de quando você liberou; sem, saem.
    if ((Get-Date) -lt $script:ProxLimpezaConfiaveis) { return }
    $script:ProxLimpezaConfiaveis = (Get-Date).AddHours(1)
    $l = @(Get-Confiaveis); if (-not $l.Count) { return }
    $fica = @(); $mudou = $false
    foreach ($e in $l) {
        if (-not "$($e.ate)") {
            $selo = ''; try { $selo = Get-SeloConfianca "$($e.caminho)" } catch { }
            $desde = Get-Date; try { $desde = [datetime]::ParseExact("$($e.desde)", 'yyyy-MM-dd HH:mm:ss', $null) } catch { }
            $e = [pscustomobject]@{ caminho = "$($e.caminho)"; sha256 = "$($e.sha256)"; desde = $desde.ToString('yyyy-MM-dd HH:mm:ss')
                                    ate = $desde.AddDays($DiasConfianca).ToString('yyyy-MM-dd HH:mm:ss'); selo = $selo; motivo = "$($e.motivo)" }
            $mudou = $true
        }
        if (Get-ValidadeConfiavel $e) { $fica += $e; continue }
        $mudou = $true
        $porque = 'passou de 30 dias'; if (-not "$($e.selo)") { $porque = 'sem assinatura valida nem fonte conhecida' }
        Write-Log 'INFO' "Saiu dos confiaveis ($porque): $($e.caminho). Na proxima analise o WebGuardian pede a sua avaliacao de novo."
    }
    if ($mudou) { Save-Confiaveis $fica }
}
function Remove-Confiavel([int]$Indice) {
    $l = @(Get-Confiaveis | Where-Object { Get-ValidadeConfiavel $_ })   # o mesmo número que o painel mostra
    if ($Indice -lt 0 -or $Indice -ge $l.Count) { return 'Item nao encontrado na lista de confiaveis.' }
    $sai = $l[$Indice].caminho
    Save-Confiaveis @(Get-Confiaveis | Where-Object { $_.caminho -ne $sai })
    Write-Log 'INFO' "Programa removido dos confiaveis: $sai"
    return "Removido dos confiaveis: $([IO.Path]::GetFileName($sai)). Ele volta a ser vigiado normalmente."
}
# ---------------- Lista de exceções (programas SEM assinatura que você aprovou de propósito) ----------------
# Pedido do Luiz (30/11/2026). Sem assinatura, um Liberar vale só daquela vez; a exceção é a escolha explícita de
# não ser perguntado de novo sobre ESTE arquivo. Não vence com o tempo, mas guarda o SHA-256: se o arquivo for
# trocado (atualização, vírus no lugar), a exceção deixa de valer. Pôr na lista pede a confirmação do Windows.
# Exceção nunca vale contra comando com padrão de ataque (download, código escondido, script remoto).
$ArqExcecoes = Join-Path $Pasta 'excecoes.json'
function Get-Excecoes {
    if (-not (Test-Path $ArqExcecoes)) { return @() }
    try { $l = Get-Content $ArqExcecoes -Raw -Encoding UTF8 | ConvertFrom-Json; return @($l | Where-Object { $_ }) } catch { return @() }
}
function Save-Excecoes($Lista) {
    ConvertTo-Json -InputObject @($Lista) -Depth 3 | Set-Content $ArqExcecoes -Encoding UTF8
    $script:CacheAssinatura = @{}   # reavalia tudo com a lista nova
}
function Get-ExeDoItem($Item) {
    # O programa por trás de um item da quarentena (só programas; IP, conta, proxy... não têm)
    switch ("$($Item.Tipo)") {
        'Processo'      { return "$($Item.Desfazer.Caminho)" }
        { $_ -in 'Servico', 'Tarefa' } { return "$($Item.Desfazer.Exe)" }
        'Inicializacao' { return "$(Get-ExeDeComando "$($Item.Desfazer.Valor)")" }
    }
    return ''
}
function Add-Excecao([string]$Caminho, [string]$Motivo) {
    if (-not $Caminho -or -not (Test-Path -LiteralPath $Caminho -PathType Leaf)) { return 'O programa nao existe mais nesse caminho: nada a colocar na lista de excecoes.' }
    $selo = Get-SeloConfianca $Caminho
    if ($selo) { return "Este programa tem $selo`: ele nao precisa da lista de excecoes. Ao liberar, fica nos confiaveis por $DiasConfianca dias." }
    $h = (Get-FileHash -LiteralPath $Caminho -Algorithm SHA256).Hash
    $l = @(Get-Excecoes | Where-Object { $_.caminho -ne $Caminho })
    $l += [pscustomobject]@{ caminho = $Caminho; sha256 = $h; desde = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); motivo = $Motivo }
    Save-Excecoes $l
    Write-Log 'INFO' "Programa SEM assinatura posto na lista de excecoes: $Caminho ($Motivo)"
    return "Na lista de excecoes: $([IO.Path]::GetFileName($Caminho)). Ele nao e mais isolado nem perguntado enquanto for este mesmo arquivo."
}
function Remove-Excecao([int]$Indice) {
    $l = @(Get-Excecoes)
    if ($Indice -lt 0 -or $Indice -ge $l.Count) { return 'Item nao encontrado na lista de excecoes.' }
    $sai = $l[$Indice].caminho
    Save-Excecoes @($l | Where-Object { $_.caminho -ne $sai })
    Write-Log 'INFO' "Programa tirado da lista de excecoes: $sai"
    return "Tirado das excecoes: $([IO.Path]::GetFileName($sai)). Ele volta a ser vigiado e avaliado a cada vez."
}
function Test-Excecao([string]$Caminho) {
    if (-not $Caminho) { return $false }
    $e = @(Get-Excecoes | Where-Object { $_.caminho -eq $Caminho })
    if (-not $e.Count) { return $false }
    try { return ((Get-FileHash -LiteralPath $Caminho -Algorithm SHA256).Hash -eq $e[0].sha256) } catch { return $false }
}
function Invoke-ExcecaoItem([string]$Id) {
    # Painel: "Exceção" num item isolado (libera e põe na lista) ou num programa já liberado (só põe na lista)
    $i = @(Get-Quarentena | Where-Object { "$($_.Id)" -eq $Id }) | Select-Object -First 1
    if (-not $i) { return 'Nenhum item com esse numero.' }
    $exe = Get-ExeDoItem $i
    if (-not $exe) { return "O #$Id nao e um programa: a lista de excecoes vale so para programas." }
    if ("$($i.Estado)" -notin 'ISOLADO', 'LIBERADO') { return "O #$Id ja foi decidido ($("$($i.Estado)".ToLower()))." }
    if (Get-SeloConfianca $exe) { return Add-Excecao $exe '' }   # assinado: explica e não muda nada
    # Primeiro a exceção: assim o Liberar já sabe que não é "só desta vez"
    $msgs = @(Add-Excecao $exe "Excecao pedida por voce (#$($i.Id) $($i.Tipo))")
    if ("$($i.Estado)" -eq 'ISOLADO' -and (Test-Excecao $exe)) { $msgs += Invoke-AcaoItem 'liberar' $Id }
    return ($msgs -join "`n")
}

function Test-Confiavel([string]$Caminho) {
    if (-not $Caminho) { return $false }
    $e = @(Get-Confiaveis | Where-Object { $_.caminho -eq $Caminho })
    if (-not $e.Count) { return $false }
    if (-not (Get-ValidadeConfiavel $e[0])) { return $false }   # mais de 30 dias, ou sem assinatura nem fonte conhecida
    try { return ((Get-FileHash -LiteralPath $Caminho -Algorithm SHA256).Hash -eq $e[0].sha256) } catch { return $false }
}

# ================= CONTEXTO DO PROGRAMA: um "Fui eu" vale para o pacote inteiro =================
# Pedido do Luiz (14/12/2026): um programa baixado traz dezenas de arquivos (DLLs, traduções...). Em vez de uma
# pergunta por arquivo, o WebGuardian reconhece a pasta do programa, pergunta UMA vez e, depois do "Fui eu", dá uma
# nota de confiança (0 a 100%) a cada arquivo dele: só avisa os que ficam abaixo de $MinConfianca e isola os abaixo
# de $LimiteIsolar. A aprovação vale $DiasConfianca dias e cada arquivo é preso ao SHA-256: se for trocado, ganha nota nova.
# Nunca vale contra ameaça do antivírus, regra de golpe grave ou comando com padrão de ataque.
$ArqProgramas = Join-Path $Pasta 'programas.json'
$MinConfianca = 70; $LimiteIsolar = 40; $MaxArquivosPrograma = 3000; $MaxAvisosPrograma = 5
$ExtCompactados = @('.zip', '.rar', '.7z', '.cab', '.tar', '.gz', '.tgz')
$ExtScript = @('.js', '.jse', '.vbs', '.vbe', '.wsf', '.wsh', '.hta', '.bat', '.cmd', '.ps1', '.reg')
$NomesDoWindows = @('svchost.exe', 'explorer.exe', 'lsass.exe', 'services.exe', 'csrss.exe', 'winlogon.exe', 'smss.exe', 'wininit.exe',
                    'spoolsv.exe', 'taskhostw.exe', 'dllhost.exe', 'conhost.exe', 'rundll32.exe', 'ctfmon.exe', 'runtimebroker.exe', 'sihost.exe')
$script:Programas = $null; $script:IdxProgramas = @{}; $script:FilaPrograma = New-Object System.Collections.Queue
$script:ProgramasMudou = $false; $script:ProxSalvarProgramas = [datetime]::MinValue
$script:ProxFilaPrograma = [datetime]::MinValue; $script:ProxValidadeProgramas = [datetime]::MinValue

function Get-Programas {
    if ($null -ne $script:Programas) { return @($script:Programas.ToArray()) }
    $script:Programas = New-Object System.Collections.ArrayList; $script:IdxProgramas = @{}
    $l = $null
    if (Test-Path -LiteralPath $ArqProgramas) { try { $l = [IO.File]::ReadAllText($ArqProgramas, [Text.Encoding]::UTF8).TrimStart([char]0xFEFF) | ConvertFrom-Json } catch { $l = $null } }
    foreach ($p in @($l | Where-Object { $_ })) {
        $arqs = New-Object System.Collections.ArrayList
        foreach ($a in @($p.arquivos | Where-Object { $_ })) { [void]$arqs.Add($a); $script:IdxProgramas["$($p.id)|$("$($a.caminho)".ToLowerInvariant())"] = $a }
        $p.arquivos = $arqs
        [void]$script:Programas.Add($p)
        if ($p.estado -eq 'aprovado' -and -not $p.conferido) { Add-InventarioPrograma $p }   # o monitor reiniciou no meio da conferência
    }
    return @($script:Programas.ToArray())
}
function Save-Programas {
    [void](Get-Programas)
    [IO.File]::WriteAllText($ArqProgramas, (ConvertTo-Json -InputObject @($script:Programas.ToArray()) -Depth 5), (New-Object Text.UTF8Encoding $false))
    $script:ProgramasMudou = $false; $script:ProxSalvarProgramas = (Get-Date).AddSeconds(5)
}

function Test-PastaDeDownloads([string]$Dir, [string]$Filho) {
    # A pasta guarda compactados baixados (o .zip do próprio $Filho, ou qualquer um vindo da internet)? Então ela é
    # uma pasta SUA com vários downloads, não a pasta de um programa só.
    foreach ($z in @(Get-ChildItem -LiteralPath $Dir -File -ErrorAction SilentlyContinue | Where-Object { $ExtCompactados -contains $_.Extension.ToLower() } | Select-Object -First 50)) {
        if ($Filho -and $z.BaseName -eq $Filho) { return $true }
        $m = Get-MarcaDownload $z.FullName
        if ($m -and $m.Origem) { return $true }
    }
    return $false
}
function Get-RaizPrograma([string]$Arq, [datetime]$Ref = (Get-Date)) {
    # A pasta do programa a que o arquivo pertence, ou '' (arquivo solto, pasta antiga ou pasta com vários downloads).
    # Sobe enquanto a pasta de cima nasceu junto; nunca chega a Downloads/Área de Trabalho/Documentos.
    $dir = ''; try { $dir = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Arq)) } catch { return '' }
    $bases = @(Get-PastasVigiadas | ForEach-Object { "$($_.Pasta)".TrimEnd('\') } | Where-Object { $_ })
    if (-not $dir -or $bases -contains $dir) { return '' }
    if (-not @($bases | Where-Object { $dir.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count) { return '' }
    if (Test-PastaDeDownloads $dir '') { return '' }
    while ($true) {
        $pai = [IO.Path]::GetDirectoryName($dir)
        if (-not $pai -or $bases -contains $pai) { break }
        if (Test-PastaDeDownloads $pai ([IO.Path]::GetFileName($dir))) { break }
        try { if ([IO.Directory]::GetCreationTime($pai) -lt [IO.Directory]::GetCreationTime($dir).AddMinutes(-2)) { break } } catch { break }
        $dir = $pai
    }
    # Programa recém-baixado = pasta nova. Numa pasta antiga sua, cada arquivo é avaliado sozinho.
    if ([IO.Directory]::GetCreationTime($dir) -lt $Ref.AddHours(-24)) { return '' }
    return $dir
}
function Find-Programa([string]$Arq) {
    if (-not $Arq) { return $null }
    $c = ''; try { $c = [IO.Path]::GetFullPath($Arq) } catch { return $null }
    return (Get-Programas | Where-Object { $c.StartsWith("$($_.raiz)\", [StringComparison]::OrdinalIgnoreCase) } | Sort-Object { "$($_.raiz)".Length } -Descending | Select-Object -First 1)
}
function New-Programa([string]$Raiz, [string]$Origem) {
    $todos = @(Get-Programas)
    $id = [int]((Get-Date) - [datetime]'2026-01-01').TotalSeconds   # nunca repete: uma pergunta antiga do Vigia não pode valer para outro programa
    if ($todos.Count) { $id = [Math]::Max($id, [int]($todos | Measure-Object id -Maximum).Maximum + 1) }
    $p = [pscustomobject]@{ id = $id; nome = [IO.Path]::GetFileName($Raiz); raiz = $Raiz; origem = $Origem; estado = 'perguntando'; avisado = $false
                            criado = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); desde = ''; ate = ''; conferido = $false; baixos = 0; arquivos = (New-Object System.Collections.ArrayList) }
    [void]$script:Programas.Add($p); $script:ProgramasMudou = $true
    return $p
}
function Test-ProgramaValido($P) {
    if (-not $P -or "$($P.estado)" -ne 'aprovado') { return $false }
    try { return ([datetime]::ParseExact("$($P.ate)", 'yyyy-MM-dd HH:mm:ss', $null) -gt (Get-Date)) } catch { return $false }
}

# ---------------- A nota de confiança de um arquivo ----------------
function Get-VereditoAntivirus([string]$Arq) {
    # 'limpo', 'ameaca', 'bloqueado', 'sumiu' ou 'indisponivel'. Confere com a base do antivírus ativo (AMSI).
    if (-not (Test-AmsiDefender) -and -not (Test-AmsiOutroAntivirus)) { return 'indisponivel' }
    try {
        $r = ''
        if (([IO.FileInfo]$Arq).Length -gt 64MB) { $r = [Guardiao.Varredor]::VerificarPartes($Arq, 64, 16) } else { $r = [Guardiao.Varredor]::Verificar($Arq, 64) }
        if ($r -in 'limpo', 'ameaca', 'bloqueado', 'sumiu') { return $r }
    } catch { }
    return 'indisponivel'
}
function Get-ConfiancaArquivo([string]$Arq, [string]$Av, $Regra, [bool]$Tardio) {
    # Começa em 45 e soma ou tira pontos pelo que dá para conferir neste PC, sem internet
    $mot = @(); $n = [IO.Path]::GetFileName($Arq); $ext = [IO.Path]::GetExtension($Arq).ToLower()
    if ($Av -in 'ameaca', 'bloqueado') { return @{ pct = 0; motivos = @('o antivirus apontou virus neste arquivo') } }
    if ($Regra -and $Regra.Nivel -eq 'isolar') { return @{ pct = 0; motivos = @("$($Regra.Motivo)") } }
    $script:CacheEditor.Remove($Arq)
    $ed = Get-Editor $Arq
    if (($ed -eq 'microsoft' -or $ed -like 'assinado:*') -and $Av -eq 'limpo') { return @{ pct = 97; motivos = @('assinatura digital valida') } }
    $pct = 45 + 25                                                     # faz parte do pacote que você baixou
    if ($Av -eq 'limpo') { $pct += 20 } else { $mot += 'o antivirus nao conseguiu conferir' }
    if ($ed -eq 'sem-assinatura') {
        $st = ''; try { $st = "$((Get-AuthenticodeSignature -LiteralPath $Arq).Status)" } catch { }
        if ($st -eq 'HashMismatch') { $pct -= 55; $mot += 'a assinatura digital nao confere: o arquivo foi alterado depois de assinado' }
    }
    if ($NomesDoWindows -contains $n.ToLower()) { $pct -= 55; $mot += "usa o nome de um programa do Windows ($n)" }
    if ($ext -in '.js', '.jse') { $pct -= 15; $mot += "script ($ext)" }
    elseif ($ext -in '.bat', '.cmd', '.ps1') { $pct -= 10; $mot += "script ($ext)" }
    elseif ($Regra) { $pct -= 30; $mot += "$($Regra.Motivo)" }        # .vbs, .hta, .lnk, .reg, imagem de disco, zip com senha...
    if ($ExtScript -contains $ext) {
        try {
            if (([IO.FileInfo]$Arq).Length -lt 2MB -and [IO.File]::ReadAllText($Arq) -match $PadraoAtaque) { $pct -= 30; $mot += 'o script tem comandos comuns em ataques (baixar e executar, codigo escondido)' }
        } catch { }
    }
    if ($Tardio) { $pct -= 25; $mot += 'apareceu ou mudou depois que voce aprovou o programa' }
    return @{ pct = [int][Math]::Max(0, [Math]::Min(97, $pct)); motivos = @($mot) }
}
function Test-ArquivoPassa($E) { return [bool]($E -and ([int]$E.pct -ge $MinConfianca -or ([int]$E.pct -gt 0 -and "$($E.aceito)" -and "$($E.aceito)" -eq "$($E.sha)"))) }   # 0% = virus ou golpe grave: nem aceitando

function Add-ArquivoPrograma($P, [string]$Arq, [string]$Av, $Regra) {
    # Dá a nota ao arquivo e guarda junto com o SHA-256. $null = não deu para ler, ou o antivírus não respondeu.
    $Arq = [IO.Path]::GetFullPath($Arq)
    $sha = ''; try { $sha = (Get-FileHash -LiteralPath $Arq -Algorithm SHA256 -ErrorAction Stop).Hash } catch { return $null }
    $k = "$($P.id)|$($Arq.ToLowerInvariant())"; $ant = $script:IdxProgramas[$k]
    if ($ant -and $ant.sha -eq $sha -and $Av -notin 'ameaca', 'bloqueado') { return $ant }   # o mesmo arquivo: a nota continua
    if (-not $Av) { $Av = Get-VereditoAntivirus $Arq }
    if ($Av -notin 'limpo', 'ameaca', 'bloqueado') { return $null }
    if (-not $Regra) { $Regra = Get-RegraGolpe $Arq ([IO.Path]::GetFileName($Arq)) }
    $tardio = $false
    if ($P.estado -eq 'aprovado' -and $P.conferido) { try { $tardio = ([datetime]::ParseExact("$($P.desde)", 'yyyy-MM-dd HH:mm:ss', $null).AddHours(24) -lt (Get-Date)) } catch { $tardio = $true } }
    $c = Get-ConfiancaArquivo $Arq $Av $Regra $tardio
    if ($ant) { $ant.sha = $sha; $ant.pct = $c.pct; $ant.motivos = @($c.motivos); $ant.avisado = $false }
    else {
        $n = 1; if ($P.arquivos.Count) { $n = [int]$P.arquivos[$P.arquivos.Count - 1].n + 1 }
        $ant = [pscustomobject]@{ n = $n; caminho = $Arq; sha = $sha; pct = $c.pct; motivos = @($c.motivos); aceito = ''; avisado = $false }
        [void]$P.arquivos.Add($ant); $script:IdxProgramas[$k] = $ant
    }
    $script:ProgramasMudou = $true
    return $ant
}
function Invoke-ArquivoBaixo($P, $E) {
    # Arquivo abaixo da confiança mínima: avisa (uma vez); muito abaixo, vai para a quarentena. Devolve o resultado para a lista.
    $nm = [IO.Path]::GetFileName("$($E.caminho)"); $mot = "confianca de $($E.pct)% (minimo $MinConfianca%): $(@($E.motivos) -join '; ')"
    if ($E.avisado) { return 'suspeito' }
    $E.avisado = $true; $P.baixos = [int]$P.baixos + 1; $script:ProgramasMudou = $true
    if ([int]$E.pct -lt $LimiteIsolar) {
        if (Lock-ArquivoBaixado "$($E.caminho)" "Arquivo do programa $($P.nome) com $mot") { return 'isolado' }
        return 'suspeito'
    }
    if ([int]$P.baixos -gt $MaxAvisosPrograma) { Write-Log 'INFO' "Mais um arquivo de $($P.nome) com ${mot}: $($E.caminho)"; return 'suspeito' }
    Write-Log 'ALERTA' "[Download] $nm - $mot | programa #$($P.id) arquivo #$($E.n)"
    Show-Alerta 'WebGuardian: arquivo suspeito no programa' "$nm, de $($P.nome)`nConfiança de $($E.pct)%: $(@($E.motivos) -join '; ')"
    return 'suspeito'
}
function Send-PerguntaPrograma($P) {
    $P.avisado = $true; $script:ProgramasMudou = $true
    Write-Log 'ALERTA' "[Download] $($P.nome) - programa SEM assinatura digital (o antivirus nao achou virus) | programa #$($P.id)"
    Show-Alerta 'WebGuardian: programa sem assinatura' "$($P.nome)`nFoi você que baixou? Responda uma vez no painel: vale para o programa inteiro."
}

# ---------------- Aprovar, conferir o pacote inteiro, recusar, esquecer ----------------
function Add-InventarioPrograma($P) {
    # Põe na fila todos os arquivos do programa que podem rodar (sem seguir atalhos de pasta)
    $pilha = New-Object System.Collections.Stack; $pilha.Push("$($P.raiz)"); $n = 0
    while ($pilha.Count -and $n -lt $MaxArquivosPrograma) {
        $dir = $pilha.Pop()
        foreach ($i in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue)) {
            if (([int64]$i.Attributes -band 0x441400) -ne 0) { continue }   # atalho de pasta ou arquivo só na nuvem
            if ($i.PSIsContainer) { $pilha.Push($i.FullName); continue }
            $x = $i.Extension.ToLower()
            if (($ExtExecutaveis -contains $x) -or ($ExtGolpe -contains $x) -or ($ExtIsolarSempre -contains $x)) { $script:FilaPrograma.Enqueue(@{ Id = [int]$P.id; Arq = $i.FullName }); $n++ }
        }
    }
    $script:FilaPrograma.Enqueue(@{ Id = [int]$P.id; Arq = '' })   # fim deste programa
}
function Approve-Programa($P, [string]$Motivo) {
    $agora = Get-Date
    $P.estado = 'aprovado'; $P.avisado = $true; $P.conferido = $false; $P.baixos = 0
    $P.desde = $agora.ToString('yyyy-MM-dd HH:mm:ss'); $P.ate = $agora.AddDays($DiasConfianca).ToString('yyyy-MM-dd HH:mm:ss')
    Add-InventarioPrograma $P
    Save-Programas; $script:CacheAssinatura = @{}
    Write-Log 'INFO' "Programa aprovado por voce: $($P.nome) ($Motivo). Vale para a pasta $($P.raiz) ate $($agora.AddDays($DiasConfianca).ToString('dd/MM/yyyy')); so aviso arquivo com menos de $MinConfianca% de confianca."
}
function Approve-ProgramaDoArquivo([string]$Arq, [string]$Motivo, [datetime]$Ref = (Get-Date)) {
    # Aprova o programa a que este arquivo pertence. Devolve o programa, ou $null se o arquivo é solto.
    $p = Find-Programa $Arq
    if (-not $p) { $raiz = Get-RaizPrograma $Arq $Ref; if (-not $raiz) { return $null }; $p = New-Programa $raiz '' }
    if (-not (Test-ProgramaValido $p)) { Approve-Programa $p $Motivo }
    return $p
}
function Set-ArquivoAceito([string]$Arq) {
    # Você disse que ESTE arquivo (mesmo SHA-256) está certo, mesmo com a nota baixa
    $p = Find-Programa $Arq; if (-not $p) { return $false }
    $e = $script:IdxProgramas["$($p.id)|$([IO.Path]::GetFullPath($Arq).ToLowerInvariant())"]; if (-not $e) { return $false }
    $e.aceito = "$($e.sha)"; Save-Programas; $script:CacheAssinatura = @{}
    Write-Log 'INFO' "Arquivo aceito por voce no programa $($p.nome): $Arq ($($e.pct)% de confianca)"
    return $true
}
function Remove-Programa([int]$Id) {
    $p = Get-Programas | Where-Object { [int]$_.id -eq $Id } | Select-Object -First 1
    if (-not $p) { return 'Programa nao encontrado na lista.' }
    foreach ($e in @($p.arquivos)) { $script:IdxProgramas.Remove("$Id|$("$($e.caminho)".ToLowerInvariant())") }
    $script:Programas.Remove($p); Save-Programas; $script:CacheAssinatura = @{}
    Write-Log 'INFO' "Programa tirado da lista de aprovados: $($p.nome)"
    return "Tirado da lista: $($p.nome). Os arquivos dele voltam a ser avaliados um a um."
}
function Test-ProgramaAprovado([string]$Arq) {
    # O arquivo faz parte de um programa que você aprovou E tem confiança suficiente (confere o SHA-256)?
    $p = Find-Programa $Arq
    if (-not (Test-ProgramaValido $p)) { return $false }
    if (-not (Test-Path -LiteralPath $Arq -PathType Leaf -ErrorAction SilentlyContinue)) { return $false }
    $e = Add-ArquivoPrograma $p $Arq '' $null
    if (-not $e) { return $false }
    if (Test-ArquivoPassa $e) { return $true }
    [void](Invoke-ArquivoBaixo $p $e)
    return $false
}

function Resolve-DownloadNoPrograma([string]$Arq, [string]$Origem, [string]$Av, $Regra) {
    # Chamado quando um download seria avisado. Devolve $null (arquivo solto: avisa como sempre) ou @{ res; det }
    $p = Find-Programa $Arq
    if (-not $p) { $raiz = Get-RaizPrograma $Arq; if (-not $raiz) { return $null }; $p = New-Programa $raiz $Origem }
    $e = Add-ArquivoPrograma $p $Arq $Av $Regra
    if (-not $e) { return $null }
    $nm = [IO.Path]::GetFileName($Arq)
    if (-not (Test-ArquivoPassa $e)) { $r = Invoke-ArquivoBaixo $p $e; return @{ res = $r; det = "Parte de $($p.nome), com só $($e.pct)% de confiança: $(@($e.motivos) -join '; ')" } }
    if (Test-ProgramaValido $p) {
        Write-Log 'INFO' "Download aceito pelo contexto: $nm faz parte de $($p.nome), aprovado por voce ($($e.pct)% de confianca)"
        return @{ res = 'limpo'; det = "Parte de $($p.nome), que você aprovou: $($e.pct)% de confiança" }
    }
    if ($p.estado -eq 'recusado') {
        Write-Log 'INFO' "Download $nm e do programa $($p.nome), que voce NAO reconheceu: nao abra"
        return @{ res = 'sem-assinatura'; det = "Parte de $($p.nome), que você não reconheceu: não abra e apague a pasta" }
    }
    if (-not $p.avisado) { Send-PerguntaPrograma $p }
    else { Write-Log 'INFO' "Download $nm faz parte de $($p.nome) ($($e.pct)% de confianca): esperando a sua resposta sobre o programa" }
    return @{ res = 'sem-assinatura'; det = "Parte de $($p.nome), sem assinatura digital: esperando a sua resposta sobre o programa" }
}

function Read-AprovacoesVigia {
    # Respostas dadas ao Vigia sobre programas. O arquivo fica na pasta dele, que só Administradores alteram.
    $arq = Join-Path $PastaVigiaIns 'aprovacoes.json'
    if (-not (Test-Path -LiteralPath $arq)) { return }
    $l = @(Read-JsonVigia 'aprovacoes.json') | Where-Object { $_ }
    Remove-Item -LiteralPath $arq -Force -ErrorAction SilentlyContinue
    foreach ($r in @($l)) {
        $sim = ("$($r.resposta)" -eq 'sim'); $idP = 0; $idA = 0
        [void][int]::TryParse("$($r.programa)", [ref]$idP); [void][int]::TryParse("$($r.arquivo)", [ref]$idA)
        if (-not $idP) {
            # Pergunta feita antes desta versão (só tem o nome do arquivo): acha o caminho na lista de downloads
            if (-not $sim -or -not "$($r.nome)") { continue }
            $d = @($script:DownloadsRecentes | Where-Object { "$($_.nome)" -eq "$($r.nome)" -and (Test-Path -LiteralPath "$($_.caminho)" -PathType Leaf) }) | Select-Object -First 1
            if (-not $d) { continue }
            $ref = Get-Date; try { $ref = [datetime]::ParseExact("$($d.quando)", 'yyyy-MM-dd HH:mm:ss', $null) } catch { }
            [void](Approve-ProgramaDoArquivo "$($d.caminho)" 'Fui eu, no Vigia' $ref)
            continue
        }
        $p = Get-Programas | Where-Object { [int]$_.id -eq $idP } | Select-Object -First 1
        if (-not $p) { continue }
        if ($idA) {
            $e = @($p.arquivos | Where-Object { [int]$_.n -eq $idA }) | Select-Object -First 1
            if ($e -and $sim) { [void](Set-ArquivoAceito "$($e.caminho)") }
        } elseif ($sim) { Approve-Programa $p 'Fui eu, no Vigia' }
        else {
            $p.estado = 'recusado'; Save-Programas; $script:CacheAssinatura = @{}
            Write-Log 'INFO' "Programa NAO reconhecido por voce: $($p.nome). Nao abra e apague a pasta $($p.raiz)."
        }
    }
}
function Step-Programas {
    # Chamado a cada segundo pelo monitor: respostas do Vigia e um pedaço da conferência (no máximo ~0,3 s por vez)
    Read-AprovacoesVigia
    [void](Get-Programas)
    $agora = Get-Date
    if ($agora -ge $script:ProxValidadeProgramas) {
        $script:ProxValidadeProgramas = $agora.AddHours(1)
        foreach ($p in Get-Programas) {
            if (-not (Test-Path -LiteralPath "$($p.raiz)")) { [void](Remove-Programa ([int]$p.id)); continue }
            # Passou dos 30 dias: a aprovação deixa de valer e o WebGuardian pergunta de novo, uma vez
            if ($p.estado -eq 'aprovado' -and -not (Test-ProgramaValido $p)) { $p.estado = 'perguntando'; $script:CacheAssinatura = @{}; Send-PerguntaPrograma $p }
        }
    }
    if ($script:FilaPrograma.Count -and $agora -ge $script:ProxFilaPrograma) {
        $rel = [Diagnostics.Stopwatch]::StartNew()
        while ($script:FilaPrograma.Count -and $rel.ElapsedMilliseconds -lt 300) {
            $f = $script:FilaPrograma.Peek()
            $p = Get-Programas | Where-Object { [int]$_.id -eq $f.Id } | Select-Object -First 1
            if ($p -and $p.estado -eq 'aprovado') {
                if ($f.Arq) {
                    $e = Add-ArquivoPrograma $p $f.Arq '' $null
                    if (-not $e -and (Test-Path -LiteralPath $f.Arq) -and (Get-VereditoAntivirus $f.Arq) -eq 'indisponivel' -and [int]$f.Vezes -lt 5) {
                        $f.Vezes = [int]$f.Vezes + 1; $script:ProxFilaPrograma = $agora.AddSeconds(60); break   # antivírus ocupado ou desligado: tenta daqui a pouco
                    }
                    if ($e -and -not (Test-ArquivoPassa $e)) { [void](Invoke-ArquivoBaixo $p $e) }
                } else {
                    $p.conferido = $true; $ruins = @($p.arquivos | Where-Object { -not (Test-ArquivoPassa $_) }).Count
                    Write-Log 'INFO' "Programa $($p.nome) conferido: $($p.arquivos.Count) arquivos, $ruins com menos de $MinConfianca% de confianca"
                    Save-Programas
                }
            }
            [void]$script:FilaPrograma.Dequeue()
        }
    }
    if ($script:ProgramasMudou -and $agora -ge $script:ProxSalvarProgramas) { Save-Programas }
}
function Get-ProgramasPainel {
    return @(Get-Programas | Sort-Object { [int]$_.id } -Descending | ForEach-Object {
        $ruins = @($_.arquivos | Where-Object { -not (Test-ArquivoPassa $_) })
        @{ id = [int]$_.id; nome = "$($_.nome)"; raiz = "$($_.raiz)"; estado = "$($_.estado)"; ate = "$($_.ate)"; conferido = [bool]$_.conferido; total = $_.arquivos.Count
           baixos = @($ruins | Select-Object -First 5 | ForEach-Object { @{ nome = [IO.Path]::GetFileName("$($_.caminho)"); pct = [int]$_.pct } }); nbaixos = $ruins.Count } })
}

function Get-ChaveArquivo([string]$Caminho) {
    # caminho + data + tamanho: identifica ESTE arquivo (outro arquivo no mesmo lugar = outra chave)
    try { $fi = [IO.FileInfo]$Caminho; if ($fi.Exists) { return "$Caminho|$($fi.LastWriteTimeUtc.Ticks)|$($fi.Length)" } } catch { }
    return $Caminho
}
function Test-Suspeito([string]$Caminho) {
    # Suspeito = arquivo em pasta suspeita E sem assinatura digital válida
    if ([string]::IsNullOrWhiteSpace($Caminho)) { return $false }
    # A lembrança vale para ESTE arquivo: se for trocado no mesmo caminho (data/tamanho mudam), confere de novo
    $chave = Get-ChaveArquivo $Caminho
    if ($script:CacheAssinatura.ContainsKey($chave)) { return $script:CacheAssinatura[$chave] }
    $emPasta = $false
    foreach ($p in $Config.PastasSuspeitas) { if ($Caminho -like "*$p*") { $emPasta = $true; break } }
    $assinado = $false
    if (Test-Path -LiteralPath $Caminho -ErrorAction SilentlyContinue) {
        try { $assinado = ((Get-AuthenticodeSignature -LiteralPath $Caminho).Status -eq 'Valid') } catch { }
    }
    $res = ($emPasta -and -not $assinado)
    if ($res -and (Test-Confiavel $Caminho)) { $res = $false }   # você liberou ESTE arquivo antes (mesmo SHA-256)
    if ($res -and (Test-Excecao $Caminho)) { $res = $false }     # está na sua lista de exceções (mesmo SHA-256)
    if ($res -and (Test-ProgramaAprovado $Caminho)) { $res = $false }   # faz parte de um programa que você aprovou, com 70% ou mais
    $script:CacheAssinatura[$chave] = $res
    return $res
}

function Get-ExeDeComando([string]$Linha) {
    if ([string]::IsNullOrWhiteSpace($Linha)) { return $null }
    $l = [Environment]::ExpandEnvironmentVariables($Linha.Trim())
    if ($l -match '^"([^"]+)"') { return $Matches[1] }
    if ($l -match '^(.+?\.(exe|dll|sys|bat|cmd|ps1|vbs|js|scr|com))\b') { return $Matches[1] }
    return ($l -split ' ')[0]
}

$script:JobScan = $null
function Start-ScanDefender([string]$Caminho) {
    try {
        # Outro antivírus no lugar do Defender (Avast etc.): pede a ELE que confira o arquivo (AMSI)
        $outro = $null; try { $outro = Get-AntivirusSubstituto } catch { }
        if ($outro -and $Caminho -and (Test-Path -LiteralPath $Caminho) -and (Test-AmsiOutroAntivirus)) {
            $r = [Guardiao.Varredor]::Verificar($Caminho, 64)
            if ($r -eq 'ameaca' -or $r -eq 'bloqueado') { Write-Log 'CRITICO' "O $outro confirmou AMEACA em $Caminho" }
            else { Write-Log 'INFO' "$outro verificou ${Caminho}: $r" }
            return
        }
        if ($Caminho -and (Test-Path -LiteralPath $Caminho)) {
            # Pelo MpCmdRun (o processo fica aberto até o fim): se achar ameaça, o PRÓPRIO Defender cuida do arquivo.
            # Antes era Start-MpScan num Start-Job, que podia terminar no meio (o mesmo problema do B4).
            Write-Log 'INFO' "Defender: verificando $Caminho"
            Start-Process -FilePath $MpCmdRun -ArgumentList @('-Scan', '-ScanType', '3', '-File', "`"$Caminho`"") -WindowStyle Hidden -ErrorAction Stop | Out-Null
        }
    } catch { Write-Log 'INFO' "Falha ao chamar Defender: $_" }
}

# ===================== VERIFICAÇÃO DE DOWNLOADS (1.6.1) =====================
# Todo arquivo baixado (inclusive instaladores) passa pelo Windows Defender assim que termina
# de baixar. Pastas vigiadas: Downloads (tudo) e Área de Trabalho/Documentos (só arquivos que
# têm a "marca de download" do Windows, o Zone.Identifier).
$MpCmdRun = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
$ExtTemporarias = @('.crdownload', '.part', '.partial', '.download', '.opdownload', '.tmp', '.temp', '.!ut', '.aria2')
$ExtExecutaveis = @('.exe', '.msi', '.msix', '.msixbundle', '.appx', '.appxbundle', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse',
                    '.wsf', '.hta', '.scr', '.com', '.pif', '.lnk', '.dll', '.jar', '.iso', '.img', '.vhd', '.vhdx', '.reg')
$script:Vigias = @(); $script:FilaDownloads = @{}; $script:ScansDownload = @(); $script:DownloadsVistos = @{}
$script:DownloadsRecentes = New-Object System.Collections.ArrayList
$ArqDownloads = Join-Path $Pasta 'downloads.json'

function Get-PastasVigiadas {
    $dl = $null
    try { $dl = [Environment]::ExpandEnvironmentVariables((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -ErrorAction Stop).'{374DE290-123F-4565-9164-39C4925E467B}') } catch { }
    if (-not $dl -or -not (Test-Path $dl)) { $dl = Join-Path $env:USERPROFILE 'Downloads' }
    $lista = @(@{ Pasta = $dl; SoComMarca = $false })
    foreach ($p in [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyDocuments')) {
        if ($p -and (Test-Path $p) -and $p -ne $dl) { $lista += @{ Pasta = $p; SoComMarca = $true } }
    }
    return $lista
}

function Start-VigiaDownloads {
    $i = 0
    foreach ($v in Get-PastasVigiadas) {
        try {
            $w = New-Object System.IO.FileSystemWatcher $v.Pasta
            $w.IncludeSubdirectories = $true
            $w.NotifyFilter = [IO.NotifyFilters]'FileName, LastWrite, Size'
            $w.InternalBufferSize = 65536
            # Em Área de Trabalho/Documentos (muitas vezes no OneDrive) só criação/renomeação: a sincronização
            # gera "alterações" o tempo todo e não indica download novo.
            $eventos = @('Created', 'Renamed'); if (-not $v.SoComMarca) { $eventos += 'Changed' }
            foreach ($ev in $eventos) {
                Register-ObjectEvent -InputObject $w -EventName $ev -SourceIdentifier "GuardiaoDL_$($i)_$ev" -MessageData $v.SoComMarca | Out-Null
            }
            $w.EnableRaisingEvents = $true
            $script:Vigias += $w; $i++
        } catch { Write-Log 'INFO' "Nao foi possivel vigiar $($v.Pasta): $_" }
    }
    if (Test-Path $ArqDownloads) {
        try {
            $salvos = Get-Content $ArqDownloads -Raw -Encoding UTF8 | ConvertFrom-Json   # ver nota em Get-Quarentena
            foreach ($d in @($salvos)) { if ($d -and $d.nome) { [void]$script:DownloadsRecentes.Add($d) } }
        } catch { }
    }
    Write-Log 'INFO' ("Verificacao automatica de downloads ativa em: " + ((Get-PastasVigiadas | ForEach-Object { $_.Pasta }) -join ', '))
}

function Stop-VigiaDownloads {
    Get-EventSubscriber -ErrorAction SilentlyContinue | Where-Object SourceIdentifier -like 'GuardiaoDL_*' | Unregister-Event -ErrorAction SilentlyContinue
    foreach ($w in $script:Vigias) { try { $w.EnableRaisingEvents = $false; $w.Dispose() } catch { } }
}

function Get-MarcaDownload([string]$Arq) {
    # Lê a "marca da web" (Zone.Identifier) que navegadores gravam em arquivos baixados
    try {
        $z = Get-Content -LiteralPath $Arq -Stream Zone.Identifier -ErrorAction Stop
        $zona = 0; $origem = ''
        foreach ($l in $z) {
            if ($l -match '^ZoneId=(\d)') { $zona = [int]$Matches[1] }
            if ($l -match '^HostUrl=(https?://[^/\s]+)') { $origem = $Matches[1] -replace '^https?://', '' }
            elseif (-not $origem -and $l -match '^ReferrerUrl=(https?://[^/\s]+)') { $origem = $Matches[1] -replace '^https?://', '' }
        }
        return @{ Zona = $zona; Origem = $origem }
    } catch { return $null }
}

function Add-DownloadRecente($Item) {
    # Um registro por arquivo: se o mesmo arquivo foi avaliado de novo há pouco, o resultado novo substitui o antigo
    $limite = (Get-Date).AddMinutes(-30).ToString('yyyy-MM-dd HH:mm:ss')
    for ($i = $script:DownloadsRecentes.Count - 1; $i -ge 0; $i--) {
        $r = $script:DownloadsRecentes[$i]
        if ("$($r.caminho)" -eq "$($Item.caminho)" -and "$($r.quando)" -ge $limite) { $script:DownloadsRecentes.RemoveAt($i) }
    }
    [void]$script:DownloadsRecentes.Insert(0, $Item)
    while ($script:DownloadsRecentes.Count -gt 40) { $script:DownloadsRecentes.RemoveAt($script:DownloadsRecentes.Count - 1) }
    try { ConvertTo-Json -InputObject @($script:DownloadsRecentes) -Depth 3 | Set-Content $ArqDownloads -Encoding UTF8 } catch { }
}

# ------------- Regras próprias contra truques de golpe (funcionam sem internet) -------------
$CaracteresInvisiveis = @(0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x200E, 0x200F, 0x2066, 0x2067, 0x2068, 0x2069) | ForEach-Object { [char]$_ }
$ExtIsolarSempre = @('.scr', '.pif', '.cpl')                                       # quase nunca legítimos vindos da internet
$ExtGolpe        = @('.js', '.jse', '.vbs', '.vbe', '.wsf', '.wsh', '.hta', '.lnk', '.jar', '.reg', '.chm')   # comuns em golpes
$ExtImagemDisco  = @('.iso', '.img', '.vhd', '.vhdx')

function Get-RegraGolpe([string]$Arq, [string]$Nome) {
    # Devolve $null ou @{ Nivel = 'isolar'|'alertar'; Motivo }
    foreach ($c in $CaracteresInvisiveis) {
        if ($Nome.Contains($c)) { return @{ Nivel = 'isolar'; Motivo = 'nome com caractere invisível que inverte o texto para disfarçar a extensão real' } }
    }
    if ($Nome -match '(?i)\.(pdf|docx?|xlsx?|pptx?|txt|rtf|odt|csv|jpe?g|png|gif|bmp|webp|mp3|mp4|avi|mkv|mov|zip|rar|7z)[\s._-]*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|msi|ps1|cpl|jar)$') {
        return @{ Nivel = 'isolar'; Motivo = "extensão falsa: parece .$($Matches[1].ToLower()), mas na verdade é um programa (.$($Matches[2].ToLower()))" } }
    if ($Nome -match '\s{3,}\.[^.\s]+$') { return @{ Nivel = 'isolar'; Motivo = 'muitos espaços antes da extensão para escondê-la' } }
    $ext = [IO.Path]::GetExtension($Nome).ToLower()
    if ($ExtIsolarSempre -contains $ext) { return @{ Nivel = 'isolar'; Motivo = "arquivo $ext vindo da internet: quase sempre é vírus" } }
    if ($ExtGolpe -contains $ext) { return @{ Nivel = 'alertar'; Motivo = "tipo de arquivo ($ext) muito usado em golpes: não abra se não estava esperando" } }
    if ($ExtImagemDisco -contains $ext) { return @{ Nivel = 'alertar'; Motivo = 'imagem de disco: golpistas usam para escapar da proteção do Windows; confira o conteúdo antes de abrir' } }
    if ($ext -eq '.zip') {
        try {
            $fs = [IO.File]::Open($Arq, 'Open', 'Read', 'ReadWrite'); $b = New-Object byte[] 8; [void]$fs.Read($b, 0, 8); $fs.Close()
            if ($b[0] -eq 0x50 -and $b[1] -eq 0x4B -and $b[2] -eq 3 -and $b[3] -eq 4 -and ($b[6] -band 1)) {
                return @{ Nivel = 'alertar'; Motivo = 'ZIP protegido por senha: o antivírus não consegue olhar dentro (truque comum para esconder vírus)' } }
        } catch { }
    }
    return $null
}

function Lock-ArquivoBaixado([string]$Arq, [string]$Motivo) {
    # Move o arquivo para a quarentena (pasta só de Administradores). Liberar devolve; Apagar exclui.
    if ($SomenteAlertar) { Test-Alerta 'Download suspeito' ([IO.Path]::GetFileName($Arq)) $Motivo; return $false }
    $dir = Join-Path $Pasta 'quarentena-arquivos'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $nomeSeguro = [IO.Path]::GetFileName($Arq); foreach ($c in $CaracteresInvisiveis) { $nomeSeguro = $nomeSeguro.Replace([string]$c, '') }
    $guardado = Join-Path $dir ('{0}__{1}.bloqueado' -f [guid]::NewGuid().ToString('N').Substring(0, 8), $nomeSeguro)
    try { Move-Item -LiteralPath $Arq -Destination $guardado -Force -ErrorAction Stop }
    catch { Test-Alerta 'Download suspeito' $nomeSeguro "$Motivo (nao foi possivel isolar: $($_.Exception.Message))"; return $false }
    Add-Quarentena 'Arquivo' $Arq $Motivo @{ Original = $Arq; Guardado = $guardado }
    return $true
}

function Test-DetectadoPeloDefender([string]$Arq, [datetime]$Desde) {
    try {
        $alvo = [regex]::Escape($Arq)
        return [bool](Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $Desde.AddMinutes(-1) -and ((@($_.Resources) -join ' ') -match "$alvo(\s|$|,)") } | Select-Object -First 1)
    } catch { return $false }
}

# ---------- Ameaças que o Defender detecta também viram DECISÕES no painel (liberar ou apagar) ----------
# Antes elas só apareciam como "neutralizada" na aba Defender: decidir exigia abrir a Segurança do Windows.
function Get-ArquivosDeteccao($Det) {
    @(@($Det.Resources) | Where-Object { "$_" -like 'file:_*' } | ForEach-Object { "$_".Substring(6) })
}
function Get-TextoStatusDefender([int]$Status) {
    switch ($Status) {
        2       { 'limpou o arquivo' }
        3       { 'colocou o arquivo na quarentena dele' }
        4       { 'removeu o arquivo' }
        6       { 'bloqueou o arquivo' }
        { $_ -in 102, 103, 107 } { 'tentou neutralizar e FALHOU: ameaça ATIVA' }
        default { 'ainda NÃO neutralizou: ameaça ATIVA' }
    }
}
function Sync-DecisoesDefender {
    # Detecções com arquivo dos últimos 7 dias que ainda não viraram decisão (uma por ameaça + arquivo)
    $corte = (Get-Date).AddDays(-7)
    if (Test-Path $ArqAmeacasOcultas) { try { $c = [datetime]::ParseExact((Get-Content $ArqAmeacasOcultas -Raw).Trim(), 'yyyy-MM-dd HH:mm:ss', $null); if ($c -gt $corte) { $corte = $c } } catch { } }
    $dets = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -gt $corte -and [int]$_.ThreatStatusID -ne 5 -and @(Get-ArquivosDeteccao $_).Count })
    if (-not $dets.Count) { return 0 }
    $itens = @(Get-Quarentena)
    $conhecidos = @{}
    foreach ($i in @($itens | Where-Object Tipo -eq 'Ameaca')) { foreach ($x in @($i.Desfazer.Deteccoes)) { $conhecidos["$x"] = $true } }
    $novos = @($dets | Where-Object { -not $conhecidos["$($_.DetectionID)"] })
    if (-not $novos.Count) { return 0 }
    $nomes = @{}; Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $nomes["$($_.ThreatID)"] = "$($_.ThreatName)" }
    $criados = 0
    foreach ($g in @($novos | Group-Object { "$($_.ThreatID)|" + ((Get-ArquivosDeteccao $_) -join ', ') })) {
        $ids = @($g.Group | ForEach-Object { "$($_.DetectionID)" })
        $pend = @($itens | Where-Object { $_.Tipo -eq 'Ameaca' -and $_.Estado -eq 'ISOLADO' -and "$($_.Desfazer.Chave)" -eq $g.Name })
        if ($pend.Count) { $pend[0].Desfazer.Deteccoes = @(@($pend[0].Desfazer.Deteccoes) + $ids); continue }   # mesma ameaça, mesmo arquivo
        $ult = $g.Group | Sort-Object InitialDetectionTime -Descending | Select-Object -First 1
        $nome = $nomes["$($ult.ThreatID)"]; if (-not $nome) { $nome = "ameaca $($ult.ThreatID)" }
        $arqs = @(Get-ArquivosDeteccao $ult)
        $id = 1; if ($itens.Count) { $id = ([int]($itens | Measure-Object Id -Maximum).Maximum) + 1 }
        $motivo = "O Windows Defender detectou $nome e $(Get-TextoStatusDefender ([int]$ult.ThreatStatusID))"
        $itens += [pscustomobject]@{
            Id = $id; Tipo = 'Ameaca'; Alvo = ($arqs -join ', '); Motivo = $motivo
            Quando = $ult.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm:ss'); Estado = 'ISOLADO'
            Desfazer = @{ ThreatID = "$($ult.ThreatID)"; Nome = $nome; Arquivos = $arqs; Deteccoes = $ids; Chave = $g.Name; Status = [int]$ult.ThreatStatusID }
        }
        Write-Log 'ISOLADO' "#$id [Ameaca] $($arqs -join ', ') - $motivo"
        $criados++
    }
    Save-Quarentena $itens
    if ($criados) { Show-Alerta 'WebGuardian: decisao pendente' "O Defender detectou $criados ameaca(s). Decida no WebGuardian, aba Decisoes: liberar (era seguro) ou apagar." }
    return $criados
}

# --------------------- Base de assinaturas do Defender sempre atualizada ---------------------
$script:AtualizacaoDef = $null
$script:ProximaAtualizacaoDef = (Get-Date).AddMinutes(2)

function Start-AtualizacaoDefender([string]$Motivo) {
    $a = $script:AtualizacaoDef
    if ($a -and -not $a.Fim) { return 'A base do Defender ja esta sendo atualizada.' }
    $outro = Get-AntivirusSubstituto
    if ($outro) { return "O antivírus ativo deste PC é o $outro, que atualiza a própria base sozinho. A base do Defender fica parada enquanto ele estiver ligado." }
    $antes = ''; try { $antes = (Get-MpComputerStatus -ErrorAction Stop).AntivirusSignatureVersion } catch { }
    try { $p = Start-Process -FilePath $MpCmdRun -ArgumentList '-SignatureUpdate' -WindowStyle Hidden -PassThru -ErrorAction Stop }
    catch { Write-Log 'ALERTA' "Nao foi possivel atualizar a base do Defender: $_"; return 'Nao foi possivel iniciar a atualizacao da base do Defender.' }
    $script:AtualizacaoDef = @{ Processo = $p; Inicio = Get-Date; Motivo = $Motivo; Antes = $antes; Fim = $null }
    Write-Log 'INFO' "Atualizando a base de assinaturas do Defender ($Motivo)"
    return 'Atualizando a base de assinaturas do Defender. Leva de alguns segundos a poucos minutos.'
}

function Step-AtualizacaoDefender {
    $a = $script:AtualizacaoDef
    if ($a -and -not $a.Fim -and ($a.Processo.HasExited -or ((Get-Date) - $a.Inicio).TotalMinutes -gt 15)) {
        $a.Fim = Get-Date; $script:Cache.Remove('defender')
        $depois = ''; try { $depois = (Get-MpComputerStatus -ErrorAction Stop).AntivirusSignatureVersion } catch { }
        $cod = -1; if ($a.Processo.HasExited) { $cod = $a.Processo.ExitCode }
        if ($cod -eq 0) {
            if ($depois -and $depois -ne $a.Antes) { Write-Log 'INFO' "Base do Defender atualizada: versao $($a.Antes) -> $depois" }
            else { Write-Log 'INFO' "Base do Defender ja estava em dia (versao $depois)" }
        } else { Write-Log 'ALERTA' "Atualizacao da base do Defender falhou (codigo $cod). Sem internet? Tentarei de novo em 30 min."; $script:ProximaAtualizacaoDef = (Get-Date).AddMinutes(30) }
    }
    if ((Get-Date) -ge $script:ProximaAtualizacaoDef) {
        $script:ProximaAtualizacaoDef = (Get-Date).AddHours(3)
        if (-not (Get-AntivirusSubstituto)) { Start-AtualizacaoDefender 'automatica, a cada 3 horas' | Out-Null }   # com outro antivírus: ele cuida da base dele
    }
}

function Test-BaseDefenderVelha {
    # Base com mais de 3 horas? (atualiza antes de confiar só nela para um programa baixado)
    try { return ((Get-Date) - (Get-MpComputerStatus -ErrorAction Stop).AntivirusSignatureLastUpdated).TotalHours -gt 3 } catch { return $false }
}

# ------------- Outro antivírus no PC (Avast, AVG, Norton, Kaspersky, McAfee, ESET...) -------------
# Quando outro antivírus está ligado, o PRÓPRIO Windows desliga a proteção em tempo real do Defender.
# Isso é normal e não é ataque: o WebGuardian passa a tratar o outro antivírus como a proteção do PC.
function ConvertFrom-EstadoAntivirus([int]$Estado) {
    # productState da Central de Segurança: 2º byte = ligado (0x10/0x11), 3º byte = base em dia (0x00)
    $hex = '{0:X6}' -f $Estado
    return @{ Ligado = (@('10', '11') -contains $hex.Substring(2, 2)); EmDia = ($hex.Substring(4, 2) -eq '00') }
}
function Get-AntivirusRegistrados {
    $lista = @()
    try {
        foreach ($p in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)) {
            $e = ConvertFrom-EstadoAntivirus ([int]$p.productState)
            $lista += [pscustomobject]@{ Nome = "$($p.displayName)"; Ligado = $e.Ligado; EmDia = $e.EmDia
                                         Microsoft = ("$($p.displayName)" -match 'Windows Defender|Microsoft Defender') }
        }
    } catch { }
    return $lista
}
function Get-OutroAntivirus {
    # Antivírus de outra empresa registrado no Windows (o ligado primeiro), ou $null. Consulta a cada 60 s.
    $c = $script:OutroAV
    if ($c -and ((Get-Date) - $c.Quando).TotalSeconds -lt 60) { return $c.Valor }
    $outros = @(Get-AntivirusRegistrados | Where-Object { -not $_.Microsoft } | Sort-Object @{ Expression = 'Ligado'; Descending = $true })
    $v = $null; if ($outros.Count) { $v = $outros[0] }
    $script:OutroAV = @{ Quando = Get-Date; Valor = $v }
    return $v
}
function Test-DefenderAtivo {
    try { $st = Get-MpComputerStatus -ErrorAction Stop; return ([bool]$st.RealTimeProtectionEnabled -and [bool]$st.AntivirusEnabled) } catch { return $false }
}
function Get-AntivirusSubstituto {
    # Nome do outro antivírus quando ELE é a proteção ativa (Defender desligado por causa dele); senão $null
    $o = Get-OutroAntivirus
    if ($o -and $o.Ligado -and -not (Test-DefenderAtivo)) { return $o.Nome }
    return $null
}

function Step-Downloads {
    # 1) eventos do Windows -> fila (espera o arquivo parar de crescer)
    foreach ($e in @(Get-Event -ErrorAction SilentlyContinue | Where-Object SourceIdentifier -like 'GuardiaoDL_*')) {
        $arq = "$($e.SourceEventArgs.FullPath)"; $soMarca = [bool]$e.MessageData
        Remove-Event -EventIdentifier $e.EventIdentifier -ErrorAction SilentlyContinue
        if (-not $arq -or $script:FilaDownloads.ContainsKey($arq)) { continue }
        $ext = [IO.Path]::GetExtension($arq).ToLower()
        if ($ExtTemporarias -contains $ext -or [IO.Path]::GetFileName($arq) -like '~$*') { continue }
        $script:FilaDownloads[$arq] = @{ SoComMarca = $soMarca; Tamanho = -1; Gravado = 0; Estavel = $null; Desde = Get-Date }
    }
    # 2) arquivos estáveis -> regras contra golpes -> Defender (no máximo 2 verificações ao mesmo tempo)
    foreach ($arq in @($script:FilaDownloads.Keys)) {
        $f = $script:FilaDownloads[$arq]
        if (((Get-Date) - $f.Desde).TotalMinutes -gt 30) { $script:FilaDownloads.Remove($arq); continue }   # nunca terminou
        $item = Get-Item -LiteralPath $arq -ErrorAction SilentlyContinue
        if (-not $item) {
            # Sumiu antes de terminar: o Defender pode tê-lo bloqueado em tempo real (registra; senão ignora)
            $script:FilaDownloads.Remove($arq)
            $nm = [IO.Path]::GetFileName($arq)
            if (-not $f.SoComMarca -and (Test-DetectadoPeloDefender $arq $f.Desde.AddMinutes(-5))) {
                Write-Log 'CRITICO' "Download com AMEACA bloqueado pelo Defender em tempo real: $nm"
                Show-Alerta 'WebGuardian: download perigoso' "$nm`nO Defender bloqueou o arquivo assim que ele foi gravado."
                Add-DownloadRecente @{ quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); nome = $nm; caminho = $arq; origem = ''; tamanho = [int64]0
                                       resultado = 'ameaca'; detalhe = 'Bloqueado pelo Defender em tempo real, assim que foi gravado' }
            } elseif (-not $f.SoComMarca -and ($ExtExecutaveis -contains [IO.Path]::GetExtension($arq).ToLower()) -and ($outroAv = Get-AntivirusSubstituto)) {
                # Com outro antivírus não dá para consultar as detecções dele: um programa que some logo depois de
                # baixado quase sempre foi bloqueado por ele (o WebGuardian registra, sem afirmar o motivo)
                Write-Log 'ALERTA' "[Download] $nm sumiu logo depois de baixado: provavelmente o $outroAv bloqueou ou mandou para a quarentena dele"
                Add-DownloadRecente @{ quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); nome = $nm; caminho = $arq; origem = ''; tamanho = [int64]0
                                       resultado = 'removido'; detalhe = "Sumiu logo depois de baixado: provavelmente bloqueado pelo $outroAv (veja a quarentena dele)" }
            }
            continue
        }
        if ($item.PSIsContainer) { $script:FilaDownloads.Remove($arq); continue }
        # Arquivo "só na nuvem" (OneDrive etc.): não é download novo e NUNCA deve ser aberto
        # (abrir faria o Windows baixá-lo da nuvem e travaria o monitor).
        # 0x400000 = recall on data access, 0x40000 = recall on open, 0x1000 = offline
        if (([int64]$item.Attributes -band 0x441000) -ne 0) { $script:FilaDownloads.Remove($arq); continue }
        # Download terminou quando o tamanho e a data param de mudar por 3 s (sem abrir o arquivo)
        $marcaTempo = $item.LastWriteTimeUtc.Ticks
        if ($item.Length -ne $f.Tamanho -or $marcaTempo -ne $f.Gravado) { $f.Tamanho = $item.Length; $f.Gravado = $marcaTempo; $f.Estavel = Get-Date; continue }
        if (((Get-Date) - $f.Estavel).TotalSeconds -lt 3) { continue }
        if (@($script:ScansDownload).Count -ge 2) { break }
        $script:FilaDownloads.Remove($arq)
        $chave = "$arq|$($item.Length)|$($item.LastWriteTimeUtc.Ticks)"
        if ($script:DownloadsVistos.ContainsKey($chave)) { continue }
        $marca = Get-MarcaDownload $arq
        if ($f.SoComMarca -and (-not $marca -or $marca.Zona -lt 3)) { continue }   # fora de Downloads: só o que veio da internet
        $script:DownloadsVistos[$chave] = $true
        $origem = ''; if ($marca) { $origem = $marca.Origem }
        $deOnde = ''; if ($origem) { $deOnde = " (baixado de $origem)" }

        # Regras contra golpes ANTES de qualquer coisa: truques graves vão direto para a quarentena
        $regra = Get-RegraGolpe $arq $item.Name
        if ($regra -and $regra.Nivel -eq 'isolar') {
            Write-Log 'ALERTA' "[Download] $($item.Name)$deOnde - $($regra.Motivo)"
            $isolou = Lock-ArquivoBaixado $arq "Download suspeito$deOnde`: $($regra.Motivo)"
            $res = 'isolado'; if (-not $isolou) { $res = 'suspeito' }
            Add-DownloadRecente @{ quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); nome = $item.Name; caminho = $arq; origem = $origem
                                   tamanho = [int64]$item.Length; resultado = $res; detalhe = $regra.Motivo }
            continue
        }
        $p = $null
        $outroAv = Get-AntivirusSubstituto
        if (-not $outroAv) {
            # Programa baixado com a base do Defender velha: pede atualização (a verificação segue já)
            if (($ExtExecutaveis -contains [IO.Path]::GetExtension($arq).ToLower()) -and (Test-BaseDefenderVelha)) { Start-AtualizacaoDefender 'programa baixado com a base desatualizada' | Out-Null }
            # Verificação do arquivo pelo Defender (se achar ameaça, o próprio Defender bloqueia/remove)
            try { $p = Start-Process -FilePath $MpCmdRun -ArgumentList @('-Scan', '-ScanType', '3', '-File', "`"$arq`"") -WindowStyle Hidden -PassThru -ErrorAction Stop }
            catch { Write-Log 'INFO' "Nao foi possivel chamar o Defender para $($item.Name): $_" }
        }
        # Com outro antivírus ligado o Windows desliga o Defender: o WebGuardian pede ao OUTRO antivírus que confira
        # o arquivo (AMSI), em segundo plano. Regras contra golpes e assinatura digital continuam valendo.
        $tarefa = $null
        if ($outroAv -and (Test-AmsiOutroAntivirus)) { try { $tarefa = [Guardiao.Varredor]::VerificarAsync($arq, 64) } catch { } }
        $script:CacheEditor.Remove($arq)
        $script:ScansDownload += @{ Arquivo = $arq; Nome = $item.Name; Tamanho = $item.Length; Origem = $origem; Processo = $p; Inicio = Get-Date; Regra = $regra; Criado = $item.CreationTime; OutroAV = $outroAv; Tarefa = $tarefa }
    }
    # 3) verificações terminadas -> resultado
    $ainda = @()
    foreach ($s in @($script:ScansDownload | Where-Object { $_ })) {
        if ($s.Processo -and -not $s.Processo.HasExited -and ((Get-Date) - $s.Inicio).TotalMinutes -lt 20) { $ainda += $s; continue }
        if ($s.Tarefa -and -not $s.Tarefa.IsCompleted -and ((Get-Date) - $s.Inicio).TotalMinutes -lt 20) { $ainda += $s; continue }
        $codigo = -1; if ($s.Processo -and $s.Processo.HasExited) { $codigo = $s.Processo.ExitCode }
        $existe = Test-Path -LiteralPath $s.Arquivo
        $deOnde = ''; if ($s.Origem) { $deOnde = " (baixado de $($s.Origem))" }
        $ext = [IO.Path]::GetExtension($s.Arquivo).ToLower()
        $res = 'limpo'; $det = 'Nenhuma ameaca encontrada pelo Defender'
        $av = $s.OutroAV; $quemVerifica = 'Defender'; $estadoAv = ''
        if ($av) {
            $codigo = 0; $quemVerifica = $av
            $estadoAv = 'indisponivel'
            if ($s.Tarefa -and $s.Tarefa.IsCompleted -and -not $s.Tarefa.IsFaulted) { $estadoAv = "$($s.Tarefa.Result)" }
            if ($estadoAv -eq 'limpo') {
                # o outro antivírus conferiu o arquivo a pedido do WebGuardian e não achou ameaça
                $res = 'limpo'; $det = "Nenhuma ameaça encontrada pelo $av"
            } else {
                # grande demais / sem AMSI: só a proteção em tempo real dele (sem afirmar "limpo")
                $res = 'outro-av'; $det = "Não bloqueado pelo $av, o antivírus ativo deste PC (ele confere o arquivo ao gravar e ao abrir)"
            }
        }
        if ($av -and $estadoAv -eq 'ameaca') {
            # O outro antivírus apontou ameaça: o WebGuardian isola o arquivo até você decidir
            $nmA = $s.Nome
            $isolou = $false; if (Test-Path -LiteralPath $s.Arquivo) { $isolou = Lock-ArquivoBaixado $s.Arquivo "O $av encontrou uma ameaca neste download$deOnde" }
            Write-Log 'CRITICO' "Download com AMEACA encontrada pelo ${av}: $nmA$deOnde"
            Show-Alerta 'WebGuardian: download perigoso' "$nmA$deOnde`nO $av encontrou uma ameaça. $(if ($isolou) { 'O WebGuardian isolou o arquivo.' } else { '' })"
            $r1 = 'ameaca'; $d1 = "O $av encontrou uma ameaça"; if ($isolou) { $r1 = 'isolado'; $d1 = "O $av encontrou uma ameaça; o WebGuardian isolou o arquivo (aba Decisões)" }
            Add-DownloadRecente @{ quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); nome = $nmA; caminho = $s.Arquivo; origem = $s.Origem; tamanho = [int64]$s.Tamanho; resultado = $r1; detalhe = $d1 }
            continue
        }
        if ($av -and $estadoAv -eq 'bloqueado') {
            Write-Log 'CRITICO' "Download com AMEACA bloqueado pelo ${av}: $($s.Nome)$deOnde"
            Show-Alerta 'WebGuardian: download perigoso' "$($s.Nome)$deOnde`nO $av bloqueou o arquivo."
            Add-DownloadRecente @{ quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); nome = $s.Nome; caminho = $s.Arquivo; origem = $s.Origem; tamanho = [int64]$s.Tamanho; resultado = 'ameaca'; detalhe = "O $av bloqueou o arquivo" }
            continue
        }
        # Ameaça se a verificação achou, OU se a proteção em tempo real do Defender já detectou este arquivo desde que ele
        # foi criado (nesse caso a verificação manual pode responder "nada encontrado" porque o Defender já está cuidando dele)
        $desdeCriacao = $s.Inicio; if ($s.Criado -and $s.Criado -lt $s.Inicio) { $desdeCriacao = $s.Criado }
        $ameaca = (-not $av) -and (($codigo -eq 2) -or (Test-DetectadoPeloDefender $s.Arquivo $desdeCriacao))
        $ctxProg = $null
        if (-not $ameaca -and $existe -and $codigo -eq 0 -and ($s.Regra -or (($ExtExecutaveis -contains $ext) -and (Get-Editor $s.Arquivo) -eq 'sem-assinatura'))) {
            $avProg = 'limpo'; if ($av) { $avProg = $estadoAv }
            try { $ctxProg = Resolve-DownloadNoPrograma $s.Arquivo $s.Origem $avProg $s.Regra } catch { Write-Log 'INFO' "Erro no contexto do programa: $_" }
        }
        if ($ameaca) {
            $res = 'ameaca'; $det = 'O Defender encontrou uma ameaca e bloqueou o arquivo'
            Write-Log 'CRITICO' "Download com AMEACA bloqueado pelo Defender: $($s.Nome)$deOnde"
            Show-Alerta 'WebGuardian: download perigoso' "$($s.Nome)$deOnde`nO Defender bloqueou o arquivo."
        } elseif (-not $existe) {
            $res = 'removido'; $det = 'O arquivo foi apagado ou movido antes de a verificação terminar'
            if ($av) { $det = "Sumiu logo depois de baixado: provavelmente bloqueado pelo $av (veja a quarentena dele)" }
            Write-Log 'INFO' "Download $($s.Nome)$deOnde - removido antes de terminar a verificacao"
        } elseif ($codigo -ne 0) {
            # O Defender não conseguiu verificar (desligado, ocupado, arquivo protegido...): nunca chamar de "limpo"
            $res = 'erro'; $det = "Nao foi possivel verificar com o Defender (codigo $codigo). Abra com cuidado ou rode uma verificacao manual."
            Write-Log 'ALERTA' "[Download] $($s.Nome)$deOnde - NAO verificado pelo Defender (codigo $codigo)"
            Show-Alerta 'WebGuardian: download nao verificado' "$($s.Nome)$deOnde`nO Defender não conseguiu verificar este arquivo."
        } elseif ($ctxProg) {
            $res = $ctxProg.res; $det = $ctxProg.det   # parte de um programa: uma pergunta só, e a nota de confiança decide o resto
        } elseif ($s.Regra) {
            $res = 'suspeito'; $det = "$($s.Regra.Motivo). O Defender não achou ameaça conhecida."
            if ($av) { $det = "$($s.Regra.Motivo). O $av não bloqueou." }
            Write-Log 'ALERTA' "[Download] $($s.Nome)$deOnde - $($s.Regra.Motivo)"
            Show-Alerta 'WebGuardian: download suspeito' "$($s.Nome)$deOnde`nTipo de arquivo comum em golpes: não abra se não esperava."
        } elseif ($ExtExecutaveis -contains $ext) {
            $ed = Get-Editor $s.Arquivo
            if ($ed -eq 'microsoft' -or $ed -like 'assinado:*') {
                $quem = 'Microsoft'; if ($ed -like 'assinado:*') { $quem = $ed.Substring(9) }
                $det = "Instalador/programa assinado por $quem; sem ameacas"
                if ($av -and $res -eq 'limpo') { $det = "Instalador/programa assinado por $quem; nenhuma ameaça encontrada pelo $av" }
                elseif ($av) { $det = "Instalador/programa assinado por $quem; não bloqueado pelo $av" }
                Write-Log 'INFO' "Download verificado: $($s.Nome)$deOnde - $(if ($av) { "$res pelo $av" } else { 'limpo' }), assinado por $quem"
            } else {
                $res = 'sem-assinatura'; $det = 'Sem ameacas conhecidas, mas o programa NAO tem assinatura digital: so execute se confiar na origem'
                if ($av -and $estadoAv -eq 'limpo') { $det = "O $av não achou ameaça, mas o programa NÃO tem assinatura digital: só execute se confiar na origem" }
                elseif ($av) { $det = "O $av não bloqueou, mas o programa NÃO tem assinatura digital: só execute se confiar na origem" }
                Write-Log 'ALERTA' "[Download] $($s.Nome)$deOnde - programa SEM assinatura digital ($quemVerifica nao bloqueou)"
                Show-Alerta 'WebGuardian: programa sem assinatura' "$($s.Nome)$deOnde`nSó execute se confiar na origem."
            }
        } else {
            if ($av -and $res -eq 'limpo') { Write-Log 'INFO' "Download verificado: $($s.Nome)$deOnde - limpo pelo $av" }
            elseif ($av) { Write-Log 'INFO' "Download conferido: $($s.Nome)$deOnde - nao bloqueado pelo $av" }
            else { Write-Log 'INFO' "Download verificado: $($s.Nome)$deOnde - limpo" }
        }
        Add-DownloadRecente @{ quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); nome = $s.Nome; caminho = $s.Arquivo; origem = $s.Origem
                               tamanho = [int64]$s.Tamanho; resultado = $res; detalhe = $det }
    }
    $script:ScansDownload = $ainda
}

function Clear-DownloadsVerificados {
    $script:DownloadsRecentes.Clear()
    Remove-Item $ArqDownloads -ErrorAction SilentlyContinue
    Write-Log 'INFO' 'Lista de downloads verificados limpa pelo usuario'
    return 'Lista de downloads verificados limpa.'
}

function Get-DownloadsPainel {
    $lista = @()
    foreach ($s in @($script:ScansDownload | Where-Object { $_ })) {
        $lista += @{ quando = $s.Inicio.ToString('yyyy-MM-dd HH:mm:ss'); nome = $s.Nome; caminho = $s.Arquivo; origem = $s.Origem; tamanho = [int64]$s.Tamanho; resultado = 'verificando'; detalhe = $(if ($s.OutroAV) { "$($s.OutroAV) verificando agora" } else { 'Windows Defender verificando agora' }) }
    }
    foreach ($k in @($script:FilaDownloads.Keys)) {
        $lista += @{ quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); nome = [IO.Path]::GetFileName($k); caminho = $k; origem = ''; tamanho = [int64]0; resultado = 'baixando'; detalhe = 'Aguardando o download terminar' }
    }
    return @($lista + @($script:DownloadsRecentes | Select-Object -First 25))
}

# ===================== VERIFICAÇÃO RÁPIDA/COMPLETA COM PROGRESSO =====================
# A verificação é SEMPRE do próprio WebGuardian (pedido do Luiz, 30/11/2026): ele lista os arquivos, abre cada
# um e manda o conteúdo para a base de vírus do antivírus ativo (Microsoft Defender ou outro) pelo AMSI.
# Não pede a verificação do Defender e não aproveita uma que o Defender já fez. Porcentagem REAL (arquivos conferidos).
$script:Varredura = $null
$script:ConferirAgente = $null   # fim de uma verificação: o agente faz a conferência dele (Step-Agente)

function Start-Varredura([string]$Tipo, [switch]$Auto) {
    $v = $script:Varredura
    if ($v -and -not $v.Fim) { $e = Get-EstadoVarredura; return "Ja existe uma verificacao $($v.Tipo) em andamento ($($e.pct)%)." }
    # Base do antivírus ativo: outro (Avast etc.) quando ele substitui o Defender; senão a do Microsoft Defender
    $motor = Get-AntivirusSubstituto
    if (-not $motor) { $motor = $MotorDefender }
    return (Start-VarreduraAntivirus $Tipo $motor -Auto:$Auto)
}

function Get-EstadoVarredura {
    $v = $script:Varredura
    if (-not $v) { return $null }
    # Verificação própria do WebGuardian: porcentagem REAL (arquivos conferidos / total)
    $A = [Guardiao.VarreduraAv]
    if (-not $v.Fim -and (Test-FimVarreduraPropria)) {
        $v.Fim = Get-Date
        try { Complete-VarreduraAntivirus $v } catch { $v.Resultado = "Concluida com erro ao tratar o resultado: $_" }
        Write-Log 'INFO' "Verificacao propria $($v.Tipo) terminou em $([Math]::Round(($v.Fim - $v.Inicio).TotalMinutes, 1)) min. $($v.Resultado)"
        $script:ConferirAgente = @{ tipo = $v.Tipo; confirmada = [bool]$v.Confirmada; resultado = $v.Resultado; quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') }
    }
    $c = Get-ContagemVarredura
    $ate = Get-Date; if ($v.Fim) { $ate = $v.Fim }
    $dec = ($ate - $v.Inicio).TotalSeconds; $tot = $c.total; $feitos = $c.feitos
    $info = @{ tipo = $v.Tipo; motor = $v.Motor; decorrido = [int]$dec; estimado = $false; total = $tot; feitos = $feitos; auto = [bool]$v.Auto; propria = $true }
    if ($v.Fim) {
        if (((Get-Date) - $v.Fim).TotalMinutes -gt 3) { $script:Varredura = $null; return $null }   # resultado fica 3 min na tela
        return $info + @{ ativo = $false; pct = 100; restante = 0; listando = $false; base = "$tot arquivos conferidos com a base do $($v.Motor)"; resultado = $v.Resultado }
    }
    $listando = Test-ListandoVarredura; $pct = 0; $resta = 0
    if (-not $listando -and $tot -gt 0) {
        $pct = [int][Math]::Min(99, [Math]::Floor(100 * $feitos / $tot))
        if ($feitos -gt 0) { $resta = [int](($dec / $feitos) * ($tot - $feitos)) }
    }
    $base = "$feitos de $tot arquivos conferidos com a base do $($v.Motor)"; if ($listando) { $base = "listando arquivos ($tot ate agora)" }
    return $info + @{ ativo = $true; pct = $pct; restante = $resta; listando = $listando; finalizando = $false; base = $base; resultado = '' }
}
function Test-FimVarreduraPropria { return [bool][Guardiao.VarreduraAv]::Fim }
function Test-ListandoVarredura { return [bool][Guardiao.VarreduraAv]::Listando }

# ============ VERIFICAÇÃO PELO ANTIVÍRUS ATIVO (Avast, AVG, Kaspersky... ou o próprio Defender) ============
# O WebGuardian pede ao antivírus ativo do PC que confira cada arquivo pela interface oficial do Windows para
# isso (AMSI). Assim downloads e verificações rápida/completa funcionam com qualquer antivírus compatível,
# sem precisar abrir a tela dele. A porcentagem aqui é REAL (arquivos conferidos / total).
if (-not ('Guardiao.Varredor' -as [type])) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -ReferencedAssemblies ([System.IO.Compression.ZipArchive].Assembly.Location) -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace Guardiao {
    public static class Varredor {
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)] static extern int AmsiInitialize(string appName, out IntPtr ctx);
        [DllImport("amsi.dll")] static extern void AmsiUninitialize(IntPtr ctx);
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)] static extern int AmsiScanBuffer(IntPtr ctx, byte[] buffer, uint length, string contentName, IntPtr session, out int result);

        public static bool Disponivel() {
            IntPtr ctx;
            try { if (AmsiInitialize("WebGuardian", out ctx) != 0 || ctx == IntPtr.Zero) return false; AmsiUninitialize(ctx); return true; }
            catch { return false; }
        }

        static FileStream Abrir(string caminho) { return new FileStream(caminho, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); }
        internal static void LerTudo(Stream s, byte[] d) { int lidos = 0, n; while (lidos < d.Length && (n = s.Read(d, lidos, d.Length - lidos)) > 0) lidos += n; }
        static string ErroAoAbrir(Exception e, string caminho) {
            if (e is FileNotFoundException || e is DirectoryNotFoundException) return "sumiu";
            var io = e as IOException;
            if (io != null) { int cod = io.HResult & 0xFFFF; if (cod == 225 || cod == 226) return "bloqueado"; }   // ERROR_VIRUS_INFECTED / ERROR_VIRUS_DELETED
            return File.Exists(caminho) ? "erro:" + e.Message : "sumiu";
        }

        // "limpo", "ameaca", "bloqueado" (o Windows recusou abrir: o antivírus pegou), "sumiu", "grande" (acima do
        // limite: só a proteção em tempo real confere), "indisponivel" (sem AMSI) ou "erro:<mensagem>"
        public static string Verificar(string caminho, int limiteMB) {
            byte[] dados;
            try {
                var info = new FileInfo(caminho);
                if (!info.Exists) return "sumiu";
                if (info.Length > (long)limiteMB * 1024 * 1024) { using (var fs = Abrir(caminho)) { fs.ReadByte(); } return "grande"; }
                using (var fs = Abrir(caminho)) { dados = new byte[fs.Length]; LerTudo(fs, dados); }
            } catch (Exception e) { return ErroAoAbrir(e, caminho); }
            return Conferir(dados, Path.GetFileName(caminho));
        }

        // Arquivo grande: confere o COMEÇO (cabecaMB) e o FIM (caudaMB). Pega o truque de "inflar" o vírus com lixo.
        public static string VerificarPartes(string caminho, int cabecaMB, int caudaMB) {
            try {
                using (var fs = Abrir(caminho)) {
                    long len = fs.Length; string nome = Path.GetFileName(caminho);
                    byte[] a = new byte[(int)Math.Min(len, (long)cabecaMB * 1024 * 1024)]; LerTudo(fs, a);
                    string r = Conferir(a, nome + " (inicio)"); int nCab = a.Length; a = null;
                    if (r != "limpo") return r;
                    long ini = Math.Max(nCab, len - (long)caudaMB * 1024 * 1024);
                    if (len > ini) { fs.Seek(ini, SeekOrigin.Begin); byte[] b = new byte[(int)(len - ini)]; LerTudo(fs, b); r = Conferir(b, nome + " (fim)"); }
                    return r;
                }
            } catch (Exception e) { return ErroAoAbrir(e, caminho); }
        }

        public static string Conferir(byte[] dados, string nome) {
            // Arquivo vazio não tem como ter vírus; o AMSI recusa conteúdo vazio (0x80070057), o que contaria como "a base não respondeu"
            if (dados == null || dados.Length == 0) return "limpo";
            IntPtr ctx;
            try { if (AmsiInitialize("WebGuardian", out ctx) != 0 || ctx == IntPtr.Zero) return "indisponivel"; }
            catch { return "indisponivel"; }
            try {
                int res;
                if (AmsiScanBuffer(ctx, dados, (uint)dados.Length, nome, IntPtr.Zero, out res) != 0) return "indisponivel";
                if (res >= 32768) return "ameaca";                       // AMSI_RESULT_DETECTED
                if (res >= 16384 && res <= 20479) return "ameaca";       // bloqueado pela política do antivírus
                return "limpo";
            } finally { AmsiUninitialize(ctx); }
        }

        public static Task<string> VerificarAsync(string caminho, int limiteMB) {
            return Task.Run(() => Verificar(caminho, limiteMB));
        }
    }

    // Contagem de uma verificação (a grande ou a de um compactado com senha, feita depois)
    public class Coletor {
        public int Total, Feitos, Grandes, Erros, SemMotor, Compactados, Internos, NaoAbertos, Bombas;
        public readonly List<string> Encontrados = new List<string>();   // "arquivo|ameaca ou bloqueado|o que estava dentro"
        public readonly List<string> Protegidos = new List<string>();    // "arquivo|o que estava dentro" (compactado com senha)
        public readonly List<string> Extraidos = new List<string>();     // "pasta temporaria|arquivo" (extração pelo WinRAR)
        public readonly object Trava = new object();
        public void Registrar(string arq, string r, string interno) {
            if (r == "ameaca" || r == "bloqueado") { lock (Trava) { Encontrados.Add(arq + "|" + r + "|" + interno); } }
            else if (r == "indisponivel") Interlocked.Increment(ref SemMotor);
            else if (r.StartsWith("erro:")) Interlocked.Increment(ref Erros);
        }
        public void Protegido(string arq, string interno) { lock (Trava) { Protegidos.Add(arq + "|" + interno); } }
    }

    // Verificação rápida/completa PRÓPRIA em segundo plano: lista os arquivos (pela extensão e pelo conteúdo),
    // e manda a base do antivírus conferir cada um, com 3 trabalhadores de prioridade baixa
    public static class VarreduraAv {
        public static Coletor Atual = new Coletor();
        public static volatile bool Fim = true, Listando;
        public static string WinRar = "";       // WinRAR.exe confiável (Arquivos de Programas, assinado); vazio = sem WinRAR
        public static string PastaTemp = "";    // onde o WinRAR extrai (pasta protegida do WebGuardian)
        public static int Trabalhadores = 3, CaudaMB = 16;
        const long LimiteTotalCompactado = 1024L * 1024 * 1024, LimiteCompactadoWinRar = 2048L * 1024 * 1024;
        const int MaxEntradas = 5000, NivelMax = 2;
        static readonly SemaphoreSlim umGrande = new SemaphoreSlim(1);   // um arquivo grande por vez (memória)

        // Compatibilidade com o PowerShell: números da verificação atual
        public static int Total { get { return Atual.Total; } }
        public static int Feitos { get { return Atual.Feitos; } }
        public static string[] Encontrados() { lock (Atual.Trava) { return Atual.Encontrados.ToArray(); } }
        public static string[] Protegidos() { lock (Atual.Trava) { return Atual.Protegidos.ToArray(); } }
        public static string[] Extraidos() { lock (Atual.Trava) { return Atual.Extraidos.ToArray(); } }

        public static void Iniciar(string[] pastas, string[] arquivos, string[] extensoes, string[] ignorar, int limiteMB) {
            Atual = new Coletor(); Listando = true; Fim = false;
            var c = Atual;
            var t = new Thread(() => Rodar(c, pastas, arquivos, extensoes, ignorar, limiteMB));
            t.IsBackground = true; t.Priority = ThreadPriority.BelowNormal; t.Start();
        }

        // Tipo pelo CONTEÚDO (primeiros bytes): pega o vírus renomeado ("foto.jpg" que é um programa)
        public static string TipoPeloConteudo(byte[] b, int n) {
            if (n >= 2 && b[0] == 0x4D && b[1] == 0x5A) return "programa";                                         // MZ
            if (n >= 4 && b[0] == 0x50 && b[1] == 0x4B && (b[2] == 3 || b[2] == 5) && (b[3] == 4 || b[3] == 6)) return "zip";
            if (n >= 6 && b[0] == 0x52 && b[1] == 0x61 && b[2] == 0x72 && b[3] == 0x21 && b[4] == 0x1A && b[5] == 0x07) return "rar";
            if (n >= 6 && b[0] == 0x37 && b[1] == 0x7A && b[2] == 0xBC && b[3] == 0xAF && b[4] == 0x27 && b[5] == 0x1C) return "7z";
            if (n >= 4 && b[0] == 0x4D && b[1] == 0x53 && b[2] == 0x43 && b[3] == 0x46) return "cab";                // MSCF
            if (n >= 4 && b[0] == 0xD0 && b[1] == 0xCF && b[2] == 0x11 && b[3] == 0xE0) return "office";             // OLE (doc/xls antigos)
            if (n >= 4 && b[0] == 0x25 && b[1] == 0x50 && b[2] == 0x44 && b[3] == 0x46) return "pdf";                // %PDF
            if (n >= 5 && b[0] == 0x7B && b[1] == 0x5C && b[2] == 0x72 && b[3] == 0x74 && b[4] == 0x66) return "rtf"; // {\rtf
            if (n >= 4 && b[0] == 0x4C && b[1] == 0x00 && b[2] == 0x00 && b[3] == 0x00) return "atalho";             // .lnk
            return "";
        }
        public static string TipoDoArquivo(string f) {
            try { using (var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { var b = new byte[8]; int n = fs.Read(b, 0, 8); return TipoPeloConteudo(b, n); } }
            catch { return ""; }
        }

        static void Rodar(Coletor c, string[] pastas, string[] arquivos, string[] extensoes, string[] ignorar, int limiteMB) {
            try {
                var exts = new HashSet<string>(extensoes, StringComparer.OrdinalIgnoreCase);
                var lista = new List<string>(); var vistos = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var a in arquivos) if (!string.IsNullOrEmpty(a) && File.Exists(a) && vistos.Add(a)) lista.Add(a);
                var pilha = new Stack<string>();
                foreach (var p in pastas) if (!string.IsNullOrEmpty(p) && Directory.Exists(p)) pilha.Push(p);
                while (pilha.Count > 0) {
                    var dir = pilha.Pop();
                    bool pular = false;
                    foreach (var ig in ignorar) if (!string.IsNullOrEmpty(ig) && dir.IndexOf(ig, StringComparison.OrdinalIgnoreCase) >= 0) { pular = true; break; }
                    if (pular) continue;
                    try {
                        foreach (var sub in Directory.GetDirectories(dir)) {
                            try { if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) pilha.Push(sub); } catch { }
                        }
                        foreach (var f in Directory.GetFiles(dir)) {
                            try { if (((int)File.GetAttributes(f) & 0x441000) != 0) continue; } catch { continue; }   // só na nuvem: não baixa
                            if (!exts.Contains(Path.GetExtension(f)) && TipoDoArquivo(f) == "") continue;           // nem a extensão nem o conteúdo
                            if (vistos.Add(f)) lista.Add(f);
                        }
                    } catch { }
                    c.Total = lista.Count;
                }
                c.Total = lista.Count; Listando = false;
                var fila = new ConcurrentQueue<string>(lista);
                var ts = new List<Thread>();
                for (int i = 0; i < Math.Max(1, Trabalhadores); i++) {
                    var t = new Thread(() => {
                        string f;
                        while (fila.TryDequeue(out f)) {
                            try { ConferirUm(c, f, limiteMB); } catch { Interlocked.Increment(ref c.Erros); }
                            Interlocked.Increment(ref c.Feitos);
                        }
                    });
                    t.IsBackground = true; t.Priority = ThreadPriority.BelowNormal; t.Start(); ts.Add(t);
                }
                foreach (var t in ts) t.Join();
            } finally { Listando = false; Fim = true; }
        }

        public static void ConferirUm(Coletor c, string f, int limiteMB) {
            long tam;
            try { tam = new FileInfo(f).Length; } catch { Interlocked.Increment(ref c.Erros); return; }
            string r;
            if (tam > (long)limiteMB * 1024 * 1024) {
                umGrande.Wait();
                try { r = Varredor.VerificarPartes(f, limiteMB, CaudaMB); } finally { umGrande.Release(); }
                if (r == "limpo") Interlocked.Increment(ref c.Grandes);
            } else r = Varredor.Verificar(f, limiteMB);
            c.Registrar(f, r, "");
            if (r != "limpo") return;
            string tipo = TipoDoArquivo(f);
            if (tipo == "zip") AbrirZip(c, f, f, "", limiteMB);
            else if (tipo == "rar" || tipo == "7z" || tipo == "cab") AbrirComWinRar(c, f, "", limiteMB);
        }

        // Zip com senha? Lê o diretório central (o .NET não diz se a entrada é criptografada)
        public static bool ZipComSenha(Stream s) {
            try {
                long len = s.Length; int busca = (int)Math.Min(len, 65557); if (busca < 22) return false;
                var fim = new byte[busca]; s.Seek(len - busca, SeekOrigin.Begin); Varredor.LerTudo(s, fim);
                int eocd = -1;
                for (int i = busca - 22; i >= 0; i--) if (fim[i] == 0x50 && fim[i + 1] == 0x4B && fim[i + 2] == 5 && fim[i + 3] == 6) { eocd = i; break; }
                if (eocd < 0) return false;
                uint tamCd = BitConverter.ToUInt32(fim, eocd + 12), offCd = BitConverter.ToUInt32(fim, eocd + 16);
                if (offCd == 0xFFFFFFFF || tamCd > 64 * 1024 * 1024 || (long)offCd + tamCd > len) return false;
                var cd = new byte[tamCd]; s.Seek(offCd, SeekOrigin.Begin); Varredor.LerTudo(s, cd);
                int p = 0;
                while (p + 46 <= cd.Length && BitConverter.ToUInt32(cd, p) == 0x02014b50) {
                    if ((BitConverter.ToUInt16(cd, p + 8) & 1) != 0) return true;
                    p += 46 + BitConverter.ToUInt16(cd, p + 28) + BitConverter.ToUInt16(cd, p + 30) + BitConverter.ToUInt16(cd, p + 32);
                }
                return false;
            } catch { return false; }
            finally { try { s.Seek(0, SeekOrigin.Begin); } catch { } }
        }

        // Abre o zip SEM o WinRAR e manda cada arquivo de dentro para a base do antivírus (até 2 níveis de zip dentro de zip)
        public static void AbrirZip(Coletor c, string arqReal, string arqAbrir, string prefixo, int limiteMB) {
            try {
                using (var fs = new FileStream(arqAbrir, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                    if (ZipComSenha(fs)) { c.Protegido(arqReal, prefixo.TrimEnd(' ', '>')); return; }   // fica para o fim: pede a senha
                    using (var z = new ZipArchive(fs, ZipArchiveMode.Read, true)) {
                        Interlocked.Increment(ref c.Compactados); long total = 0;
                        Entradas(c, z, arqReal, prefixo, 1, limiteMB, ref total);
                    }
                }
            } catch (InvalidDataException) { }   // parece zip mas não é: o arquivo inteiro já foi conferido
            catch { Interlocked.Increment(ref c.Erros); }
        }

        static void Entradas(Coletor c, ZipArchive z, string arq, string prefixo, int nivel, int limiteMB, ref long total) {
            long limite = (long)limiteMB * 1024 * 1024; int n = 0;
            foreach (var e in z.Entries) {
                if (string.IsNullOrEmpty(e.Name)) continue;                                   // pasta
                if (++n > MaxEntradas) { Interlocked.Increment(ref c.Bombas); return; }
                long tam = e.Length;
                if (tam > 10L * 1024 * 1024 && e.CompressedLength > 0 && tam / e.CompressedLength > 1000) { Interlocked.Increment(ref c.Bombas); continue; }   // zip-bomba
                int ler = (int)Math.Min(tam, limite);
                if (total + ler > LimiteTotalCompactado) { Interlocked.Increment(ref c.Bombas); return; }
                byte[] d;
                try { d = new byte[ler]; using (var s = e.Open()) { Varredor.LerTudo(s, d); } }
                catch { Interlocked.Increment(ref c.Erros); continue; }
                total += ler;
                string interno = prefixo + e.FullName;
                string r = Varredor.Conferir(d, Path.GetFileName(arq) + " > " + interno);
                Interlocked.Increment(ref c.Internos);
                c.Registrar(arq, r, interno);
                if (r != "limpo" || nivel >= NivelMax) continue;
                if (TipoPeloConteudo(d, Math.Min(d.Length, 8)) == "zip") {
                    try {
                        using (var ms = new MemoryStream(d)) {
                            if (ZipComSenha(ms)) { c.Protegido(arq, interno); continue; }
                            using (var z2 = new ZipArchive(ms, ZipArchiveMode.Read)) { Interlocked.Increment(ref c.Compactados); Entradas(c, z2, arq, interno + " > ", nivel + 1, limiteMB, ref total); }
                        }
                    } catch { }
                }
            }
        }

        // .rar, .7z, .cab e compactados com senha: pelo WinRAR, numa pasta temporária protegida, apagada no fim.
        // Devolve "ok", "senha" (precisa de senha ou a senha está errada), "sem-winrar", "grande" ou "erro:<motivo>"
        public static string AbrirComWinRar(Coletor c, string arq, string senha, int limiteMB) {
            if (string.IsNullOrEmpty(WinRar) || !File.Exists(WinRar) || string.IsNullOrEmpty(PastaTemp)) { if (senha == "") Interlocked.Increment(ref c.NaoAbertos); return "sem-winrar"; }
            long tam; try { tam = new FileInfo(arq).Length; } catch { Interlocked.Increment(ref c.Erros); return "erro:sumiu"; }
            if (tam > LimiteCompactadoWinRar) { Interlocked.Increment(ref c.NaoAbertos); return "grande"; }
            if (senha.IndexOf('"') >= 0) return "erro:a senha tem aspas, que o WinRAR nao aceita por aqui";
            string dest = Path.Combine(PastaTemp, Guid.NewGuid().ToString("N"));
            try {
                Directory.CreateDirectory(dest);
                lock (c.Trava) { c.Extraidos.Add(dest + "|" + arq); }
                string pw = senha == "" ? "-p-" : "\"-p" + senha + "\"";
                var psi = new ProcessStartInfo(WinRar, "x -ibck -inul -y -o+ " + pw + " -- \"" + arq + "\" \"" + dest + "\\\"");
                psi.UseShellExecute = false; psi.CreateNoWindow = true; psi.WindowStyle = ProcessWindowStyle.Hidden;
                int codigo;
                using (var p = Process.Start(psi)) {
                    if (!p.WaitForExit(15 * 60 * 1000)) { try { p.Kill(); } catch { } Interlocked.Increment(ref c.Erros); return "erro:o WinRAR demorou demais"; }
                    codigo = p.ExitCode;
                }
                // 11 = senha errada (.rar). Zip com senha errada ou sem senha volta 1 ("aviso") sem extrair nada.
                // Regra: NADA extraído nunca conta como limpo.
                int extraidos = Directory.GetFiles(dest, "*", SearchOption.AllDirectories).Length;
                if (codigo == 11 || (extraidos == 0 && (codigo == 1 || codigo == 3))) {
                    if (senha == "") c.Protegido(arq, "");
                    return "senha";
                }
                if (extraidos == 0) { Interlocked.Increment(ref c.Erros); return "erro:nada foi extraido (codigo " + codigo + ")"; }
                Interlocked.Increment(ref c.Compactados);
                foreach (var f in Directory.GetFiles(dest, "*", SearchOption.AllDirectories)) {
                    string interno = f.Substring(dest.Length).TrimStart('\\');
                    string r;
                    long t2 = 0; try { t2 = new FileInfo(f).Length; } catch { }
                    if (t2 > (long)limiteMB * 1024 * 1024) { umGrande.Wait(); try { r = Varredor.VerificarPartes(f, limiteMB, CaudaMB); } finally { umGrande.Release(); } }
                    else r = Varredor.Verificar(f, limiteMB);
                    if (r == "sumiu") r = "bloqueado";      // a proteção em tempo real apagou ao extrair
                    Interlocked.Increment(ref c.Internos);
                    c.Registrar(arq, r, interno);
                    if (r == "limpo" && TipoDoArquivo(f) == "zip") AbrirZip(c, arq, f, interno + " > ", limiteMB);
                }
                if (codigo != 0 && codigo != 1) { Interlocked.Increment(ref c.Erros); return "erro:o WinRAR terminou com o codigo " + codigo + " (parte pode nao ter sido extraida; o antivirus pode ter bloqueado)"; }
                return "ok";
            } catch (Exception e) { Interlocked.Increment(ref c.Erros); return "erro:" + e.Message; }
            finally { try { if (Directory.Exists(dest)) Directory.Delete(dest, true); } catch { } }
        }

        // Compactado com senha, conferido DEPOIS, quando você digita a senha (numa tarefa à parte)
        public static Task<Coletor> ConferirComSenhaAsync(string arq, string senha, int limiteMB) {
            return Task.Run(() => {
                var c = new Coletor(); c.Total = 1;
                string r = AbrirComWinRar(c, arq, senha, limiteMB);
                if (r == "senha") c.Protegido(arq, "senha errada");
                else if (r != "ok") lock (c.Trava) { c.Protegidos.Add(arq + "|" + r); }
                c.Feitos = 1;
                return c;
            });
        }
    }
}
'@
}

# Pela extensão; além disso, o varredor confere TODO arquivo cujo conteúdo é programa, compactado, Office, PDF, RTF ou atalho
$ExtVarredura = @($ExtExecutaveis + @('.cpl', '.sys', '.ocx', '.wsh', '.chm', '.zip', '.jar', '.rar', '.7z', '.cab', '.pdf', '.doc', '.docm', '.xls', '.xlsm', '.pptm', '.rtf') | Select-Object -Unique)
$ArqVarreduraAuto = Join-Path $Pasta 'ultima_varredura_auto.txt'

function Test-AmsiOutroAntivirus {
    # O outro antivírus está registrado no AMSI? (sem isso o Windows responderia "nada encontrado" sem ninguém conferir)
    $c = $script:CacheAmsiOutro
    if ($c -and ((Get-Date) - $c.Quando).TotalMinutes -lt 10) { return $c.Valor }
    $tem = $false
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue)) {
        $dll = "$((Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\CLSID\$($k.PSChildName)\InprocServer32" -ErrorAction SilentlyContinue).'(default)')"
        if ($dll -and $dll -notmatch 'Windows Defender|MpOav\.dll') { $tem = $true }
    }
    $tem = $tem -and [Guardiao.Varredor]::Disponivel()
    $script:CacheAmsiOutro = @{ Quando = Get-Date; Valor = $tem }
    return $tem
}

$MotorDefender = 'Microsoft Defender'
function Test-AmsiDefender {
    # A base do Defender responde pelo AMSI? (provedor MpOav.dll registrado, Defender ligado e o AMSI abre)
    $c = $script:CacheAmsiDefender
    if ($c -and ((Get-Date) - $c.Quando).TotalMinutes -lt 10) { return $c.Valor }
    $tem = $false
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue)) {
        $dll = "$((Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\CLSID\$($k.PSChildName)\InprocServer32" -ErrorAction SilentlyContinue).'(default)')"
        if ($dll -match 'MpOav\.dll') { $tem = $true }
    }
    $tem = $tem -and (Test-DefenderAtivo) -and [Guardiao.Varredor]::Disponivel()
    $script:CacheAmsiDefender = @{ Quando = Get-Date; Valor = $tem }
    return $tem
}

function Get-AlvosVarredura([string]$Tipo) {
    # O que a verificação PRÓPRIA do WebGuardian confere: pastas + os programas que estão rodando agora
    $p = [Environment]::GetFolderPath('UserProfile')
    $arquivos = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Path } | Where-Object { $_ } | Select-Object -Unique)
    if ($Tipo -eq 'completa') {
        $pastas = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DeviceID)\" })
    } else {
        # rápida: onde as ameaças costumam ficar
        $pastas = @((Join-Path $p 'Downloads'), [Environment]::GetFolderPath('Desktop'), $env:TEMP, (Join-Path $env:windir 'Temp'),
                    [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'), $env:PUBLIC,
                    (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'), (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'))
    }
    return @{ pastas = @($pastas); arquivos = @($arquivos) }
}

function Start-VarreduraAntivirus([string]$Tipo, [string]$Motor, [switch]$Auto) {
    if ($Motor -eq $MotorDefender) {
        if (-not (Test-AmsiDefender)) { return 'Nao deu para comecar: a base do Microsoft Defender nao esta respondendo (Defender desligado ou AMSI indisponivel). Confira em Seguranca do Windows.' }
    } elseif (-not (Test-AmsiOutroAntivirus)) {
        return "O $Motor nao aceita pedidos de verificacao de outros programas (AMSI). Faca a verificacao pela tela do $Motor."
    }
    $alvos = Get-AlvosVarredura $Tipo
    $ignorar = @('\Windows\WinSxS\', '\System Volume Information', '\Windows\servicing\', '\$WINDOWS.~BT', '\Windows\SoftwareDistribution\Download\', (Join-Path $Pasta 'quarentena-arquivos'), $PastaExtracao)
    # WinRAR (se instalado e confiável) abre .rar, .7z, .cab e compactados com senha; sem ele, só .zip sem senha
    Remove-Item -LiteralPath $PastaExtracao -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $PastaExtracao | Out-Null
    [Guardiao.VarreduraAv]::WinRar = "$(Get-WinRarConfiavel)"; [Guardiao.VarreduraAv]::PastaTemp = $PastaExtracao
    [Guardiao.VarreduraAv]::Iniciar([string[]]$alvos.pastas, [string[]]$alvos.arquivos, [string[]]$ExtVarredura, [string[]]$ignorar, 64)
    # Versão da base usada (a mesma que o Vigia usa na conferência à parte dele)
    $baseVer = ''; if ($Motor -eq $MotorDefender) { try { $baseVer = "$((Get-MpComputerStatus -ErrorAction Stop).AntivirusSignatureVersion)" } catch { } }
    $script:Varredura = @{ Tipo = $Tipo; Inicio = Get-Date; Motor = $Motor; Fim = $null; Resultado = ''; Base = 'arquivos conferidos'; Previsto = 0; Auto = [bool]$Auto; Confirmada = $false; BaseVersao = $baseVer }
    $comoTxt = 'pedida no painel'; if ($Auto) { $comoTxt = 'automatica diaria' }
    Write-Log 'INFO' "Verificacao propria $Tipo iniciada ($comoTxt): o WebGuardian abre cada arquivo e confere com a base do $Motor"
    $tipoTxt = 'rápida'; if ($Tipo -eq 'completa') { $tipoTxt = 'completa' }
    return "Verificação $tipoTxt do WebGuardian iniciada: ele abre cada arquivo e confere com a base de vírus do $Motor. A porcentagem é real (arquivos conferidos)."
}

function Get-AchadosVarredura { return @([Guardiao.VarreduraAv]::Encontrados()) }
function Get-ProtegidosVarredura { return @([Guardiao.VarreduraAv]::Protegidos()) }
function Get-ExtraidosVarredura { return @([Guardiao.VarreduraAv]::Extraidos()) }
function Get-ContagemVarredura {
    $c = [Guardiao.VarreduraAv]::Atual
    return @{ total = [int]$c.Total; feitos = [int]$c.Feitos; grandes = [int]$c.Grandes; erros = [int]$c.Erros; semMotor = [int]$c.SemMotor
              compactados = [int]$c.Compactados; internos = [int]$c.Internos; naoAbertos = [int]$c.NaoAbertos; bombas = [int]$c.Bombas }
}

function Get-WinRarConfiavel {
    # Só o WinRAR instalado em Arquivos de Programas (só Administradores alteram) e assinado pela win.rar GmbH.
    # O monitor roda como Administrador: um WinRAR.exe numa pasta qualquer seria uma porta para vírus.
    foreach ($b in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }) {
        $exe = Join-Path $b 'WinRAR\WinRAR.exe'
        if (-not (Test-Path -LiteralPath $exe)) { continue }
        if ((Get-Editor $exe) -match '^assinado:win\.rar') { return $exe }
        Write-Log 'ALERTA' "WinRAR em $exe sem a assinatura da win.rar GmbH: nao sera usado para abrir compactados"
    }
    return ''
}
$PastaExtracao = Join-Path $Pasta 'varredura-tmp'      # extração temporária pelo WinRAR (pasta protegida; apagada a cada uso)
$ArqProtegidos = Join-Path $Pasta 'compactados_senha.json'
$script:TarefaSenha = $null

function Complete-VarreduraAntivirus($v) {
    # Terminou: isola o que o antivírus apontou (fora das pastas do sistema) e avisa
    $achados = @(Get-AchadosVarredura)
    # O que a proteção em tempo real pegou DURANTE a extração pelo WinRAR também conta (a pasta temporária diz de qual compactado veio)
    $extraidos = @{}; foreach ($x in @(Get-ExtraidosVarredura)) { $pz, $az = "$x" -split '\|', 2; $extraidos[$pz] = $az }
    if ($extraidos.Count) {
        foreach ($d in @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $v.Inicio })) {
            foreach ($rec in @($d.Resources)) {
                foreach ($pz in $extraidos.Keys) { if ("$rec" -like "*$pz*") { $achados += "$($extraidos[$pz])|bloqueado|$(("$rec" -split [regex]::Escape($pz), 2)[1].TrimStart('\'))" } }
            }
        }
    }
    $arquivosAmeaca = @{}
    foreach ($e in $achados) {
        $arq, $estado, $interno = "$e" -split '\|', 3
        $onde = $arq; if ($interno) { $onde = "$arq (dentro: $interno)" }
        if ($arquivosAmeaca.ContainsKey($arq)) { continue }
        $arquivosAmeaca[$arq] = $true
        if (-not (Test-Path -LiteralPath $arq)) { Write-Log 'CRITICO' "Verificacao $($v.Tipo): o $($v.Motor) bloqueou $onde"; continue }
        if ($estado -eq 'bloqueado' -and -not $interno) { Write-Log 'CRITICO' "Verificacao $($v.Tipo): o $($v.Motor) bloqueou $onde"; continue }
        $sistema = $arq -like "$env:windir\*" -or $arq -like "$env:ProgramFiles\*" -or $arq -like "${env:ProgramFiles(x86)}\*"
        if ($sistema) { Test-Alerta 'Ameaca no sistema' $arq "O $($v.Motor) apontou ameaca na verificacao $($v.Tipo) em $onde. Arquivo do sistema: nao foi movido. Rode a verificacao offline." }
        else { Lock-ArquivoBaixado $arq "O $($v.Motor) encontrou ameaca na verificacao $($v.Tipo)$(if ($interno) { " dentro do compactado ($interno)" })" | Out-Null }
    }
    $n = $arquivosAmeaca.Count; $c = Get-ContagemVarredura; $total = $c.total
    $dur = [Math]::Round(((Get-Date) - $v.Inicio).TotalMinutes, 1)
    $conferidos = [Math]::Max(0, $c.feitos - $c.erros - $c.semMotor)
    # Compactados com senha: ficam por último; o WebGuardian pede a senha (Step-SenhaCompactados)
    $prot = @(Add-ProtegidosVarredura @(Get-ProtegidosVarredura) $v)
    $info = @()
    if ($c.compactados) { $info += "$($c.internos) arquivo(s) de dentro de $($c.compactados) compactado(s)" }
    if ($c.grandes) { $info += "$($c.grandes) arquivo(s) acima de 64 MB conferidos no comeco e no fim" }
    $resto = @()
    if ($c.erros) { $resto += "$($c.erros) nao abriram (em uso ou sem permissao)" }
    if ($c.naoAbertos) { $resto += "$($c.naoAbertos) .rar/.7z/.cab nao abertos$(if (-not [Guardiao.VarreduraAv]::WinRar) { ' (instale o WinRAR)' } else { ' (acima de 2 GB)' })" }
    if ($c.bombas) { $resto += "$($c.bombas) parte(s) de compactado puladas (grandes ou suspeitas de zip-bomba)" }
    $extra = ''
    if ($info.Count) { $extra += " Inclui $($info -join '; ')." }
    if ($resto.Count) { $extra += " Nao conferidos: $($resto -join '; ')." }
    if ($prot.Count) { $extra += " $($prot.Count) compactado(s) com senha esperando a senha (ficaram por ultimo)." }
    # Só vale como verificação feita se a base do antivírus respondeu em todos os arquivos abertos
    $v.Confirmada = ($total -gt 0 -and $c.semMotor -eq 0 -and $c.feitos -ge $total)
    if ($n) {
        $v.Resultado = "Concluida em $dur min: $n ameaca(s) encontrada(s) pela base do $($v.Motor). Veja a aba Decisoes.$extra"
        Write-Log 'CRITICO' "Verificacao propria $($v.Tipo) (base do $($v.Motor)) encontrou $n ameaca(s) em $conferidos de $total arquivos"
        Show-Alerta 'WebGuardian: ameaca encontrada' "A verificacao $($v.Tipo) encontrou $n ameaca(s). Abra o WebGuardian."
    } elseif (-not $v.Confirmada) {
        $porque = "a base do $($v.Motor) deixou de responder em $($c.semMotor) arquivo(s)"; if ($total -eq 0) { $porque = 'nenhum arquivo foi encontrado para conferir' } elseif ($c.feitos -lt $total) { $porque = "so $($c.feitos) de $total arquivos foram conferidos" }
        $v.Resultado = "A verificacao $($v.Tipo) NAO terminou direito: $porque. Rode de novo.$extra"
        Write-Log 'ALERTA' "Verificacao propria $($v.Tipo) NAO confiavel: $porque"
    } else { $v.Resultado = "Concluida em $dur min: nenhuma ameaca encontrada ($conferidos de $total arquivos conferidos com a base do $($v.Motor)$(if ($v.BaseVersao) { " $($v.BaseVersao)" })).$extra" }
    if ($prot.Count -and -not $v.Auto) { foreach ($p in $prot) { [void]$script:FilaSenha.Add($p.id) } }
    elseif ($prot.Count) { Show-Alerta 'WebGuardian: compactados com senha' "A verificacao automatica achou $($prot.Count) compactado(s) com senha. Abra o WebGuardian (aba Defender) para digitar a senha e conferir." }
}

# ---------- Compactados com senha: conferidos por último, quando você digita a senha ----------
$script:FilaSenha = New-Object System.Collections.ArrayList
function Get-Protegidos { $l = @(); if (Test-Path $ArqProtegidos) { try { $j = Get-Content $ArqProtegidos -Raw -Encoding UTF8 | ConvertFrom-Json; $l = @($j) } catch { } }; return @($l | Where-Object { $_ }) }
function Update-ProtegidosSumidos {
    # Compactado que esperava a senha e não existe mais (apagado ou movido): sai da espera sozinho
    $lista = @(Get-Protegidos); $mudou = $false
    foreach ($p in $lista) { if ($p.estado -eq 'aguardando' -and -not (Test-Path -LiteralPath "$($p.arquivo)")) { $p.estado = 'sumiu'; $p.resultado = 'O arquivo nao existe mais (apagado ou movido).'; $mudou = $true } }
    if ($mudou) { Save-Protegidos $lista }
}
function Save-Protegidos($Lista) { ConvertTo-Json -InputObject @($Lista) -Depth 4 | Set-Content $ArqProtegidos -Encoding UTF8 }
function Add-ProtegidosVarredura($Itens, $v) {
    # Guarda os que esperam senha (sem repetir) e devolve os NOVOS desta verificação
    $lista = New-Object System.Collections.ArrayList; foreach ($p in @(Get-Protegidos)) { [void]$lista.Add($p) }
    $novos = @(); $prox = 1; foreach ($p in $lista) { if ([int]$p.id -ge $prox) { $prox = [int]$p.id + 1 } }
    foreach ($it in @($Itens)) {
        $arq, $interno = "$it" -split '\|', 2
        if (@($lista | Where-Object { $_.arquivo -eq $arq -and $_.estado -eq 'aguardando' }).Count) { continue }
        $p = [pscustomobject]@{ id = $prox; arquivo = $arq; interno = "$interno"; estado = 'aguardando'; quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); resultado = ''; tipo = $v.Tipo }
        $prox++; [void]$lista.Add($p); $novos += $p
    }
    Save-Protegidos @($lista | Select-Object -Last 50)
    if ($novos.Count) { Write-Log 'INFO' "Verificacao $($v.Tipo): $($novos.Count) compactado(s) com senha ficaram por ultimo: $(@($novos | ForEach-Object { $_.arquivo }) -join '; ')" }
    return $novos
}

function Read-SenhaNoWindows([string]$Arquivo) {
    # Janela do PRÓPRIO monitor (Administrador): um programa comum não consegue ler nem digitar nela.
    # Devolve a senha, '' (pular este) ou $null (pular todos). A senha não é gravada em lugar nenhum.
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $f = New-Object System.Windows.Forms.Form
        $f.Text = 'WebGuardian - compactado com senha'; $f.TopMost = $true; $f.StartPosition = 'CenterScreen'
        $f.FormBorderStyle = 'FixedDialog'; $f.MinimizeBox = $false; $f.MaximizeBox = $false; $f.ShowInTaskbar = $true
        $f.ClientSize = New-Object System.Drawing.Size(540, 230); $f.Font = New-Object System.Drawing.Font('Segoe UI', 10); $f.Icon = [System.Drawing.SystemIcons]::Shield
        $lb = New-Object System.Windows.Forms.Label
        $lb.Text = "A verificacao terminou e deixou este compactado por ultimo porque ele tem senha:`n$Arquivo`n`nDigite a senha para o WebGuardian abrir (pelo WinRAR, numa pasta protegida) e conferir cada arquivo de dentro. A senha nao fica gravada."
        $lb.SetBounds(16, 12, 508, 110); $f.Controls.Add($lb)
        $tb = New-Object System.Windows.Forms.TextBox; $tb.UseSystemPasswordChar = $true; $tb.SetBounds(16, 128, 508, 28); $f.Controls.Add($tb)
        $ok = New-Object System.Windows.Forms.Button; $ok.Text = 'Conferir'; $ok.SetBounds(206, 180, 100, 32); $ok.DialogResult = [System.Windows.Forms.DialogResult]::OK; $f.Controls.Add($ok)
        $pu = New-Object System.Windows.Forms.Button; $pu.Text = 'Pular este'; $pu.SetBounds(314, 180, 100, 32); $pu.DialogResult = [System.Windows.Forms.DialogResult]::Ignore; $f.Controls.Add($pu)
        $pt = New-Object System.Windows.Forms.Button; $pt.Text = 'Pular todos'; $pt.SetBounds(422, 180, 102, 32); $pt.DialogResult = [System.Windows.Forms.DialogResult]::Abort; $f.Controls.Add($pt)
        $f.AcceptButton = $ok; $f.CancelButton = $pu
        $t = New-Object System.Windows.Forms.Timer; $t.Interval = 120000   # 2 min sem resposta: pula (continua na lista do painel)
        $t.add_Tick({ $f.DialogResult = [System.Windows.Forms.DialogResult]::Ignore }.GetNewClosure()); $t.Start()
        $f.add_Shown({ $f.Activate(); $tb.Focus() }.GetNewClosure())
        $r = $f.ShowDialog(); $t.Stop(); $t.Dispose(); $senha = $tb.Text; $f.Dispose()
        if ($r -eq [System.Windows.Forms.DialogResult]::OK -and $senha) { return $senha }
        if ($r -eq [System.Windows.Forms.DialogResult]::Abort) { return $null }
        return ''
    } catch { Write-Log 'ALERTA' "Janela de senha falhou: $_"; return '' }
}

function Start-ConferirComSenha([int]$Id) {
    # Pede a senha de UM compactado e começa a conferência dele numa tarefa à parte. Devolve uma mensagem.
    if ($script:TarefaSenha) { return 'Ja estou conferindo outro compactado com senha. Aguarde terminar.' }
    $lista = @(Get-Protegidos); $p = @($lista | Where-Object { [int]$_.id -eq $Id }) | Select-Object -First 1
    if (-not $p) { return 'Item invalido.' }
    if ($p.estado -ne 'aguardando') { return 'Esse compactado ja foi conferido.' }
    if (-not (Test-Path -LiteralPath $p.arquivo)) { $p.estado = 'sumiu'; $p.resultado = 'O arquivo nao existe mais.'; Save-Protegidos $lista; return 'O arquivo nao existe mais.' }
    $wr = Get-WinRarConfiavel
    if (-not $wr) { return 'Para abrir compactados com senha, instale o WinRAR (em Arquivos de Programas) e tente de novo.' }
    # Mesma pausa das confirmações: um programa com a chave do painel não consegue abrir janelas sem parar
    if ((Get-Date) -lt $script:ConfPausaAte) { return "Aguarde $([math]::Ceiling(($script:ConfPausaAte - (Get-Date)).TotalSeconds)) s: houve pedidos seguidos sem resposta." }
    $senha = Read-SenhaNoWindows $p.arquivo
    if (-not $senha) {
        $script:ConfRecusas++; $script:ConfPausaAte = (Get-Date).AddSeconds([math]::Min(600, 30 * [math]::Pow(2, $script:ConfRecusas - 1))); $script:ConfAvisouPausa = $false
        if ($null -eq $senha) { $script:FilaSenha.Clear(); return 'Pulado: os compactados com senha continuam na lista (aba Defender).' }
        return 'Pulado: o compactado continua na lista (aba Defender).'
    }
    $script:ConfRecusas = 0
    New-Item -ItemType Directory -Force -Path $PastaExtracao | Out-Null
    [Guardiao.VarreduraAv]::WinRar = $wr; [Guardiao.VarreduraAv]::PastaTemp = $PastaExtracao
    $script:TarefaSenha = @{ Id = $Id; Inicio = Get-Date; Tarefa = [Guardiao.VarreduraAv]::ConferirComSenhaAsync($p.arquivo, $senha, 64) }
    $senha = $null
    Write-Log 'INFO' "Conferindo compactado com senha (#$Id): $($p.arquivo)"
    return 'Conferindo o compactado com a senha digitada.'
}

function Step-SenhaCompactados {
    # No laço do monitor: termina a conferência em andamento e, depois de uma verificação pedida, pede a próxima senha
    $t = $script:TarefaSenha
    if ($t) {
        if (-not $t.Tarefa.IsCompleted) { return }
        $script:TarefaSenha = $null
        $lista = @(Get-Protegidos); $p = @($lista | Where-Object { [int]$_.id -eq [int]$t.Id }) | Select-Object -First 1
        $c = $null; try { $c = $t.Tarefa.Result } catch { }
        if ($p -and $c) {
            $achou = @($c.Encontrados.ToArray()); $falha = @($c.Protegidos.ToArray())
            if ($achou.Count) {
                $p.estado = 'ameaca'; $p.resultado = "Ameaca dentro: $(@($achou | ForEach-Object { ("$_" -split '\|', 3)[2] }) -join ', ')"
                Write-Log 'CRITICO' "Compactado com senha $($p.arquivo): $($p.resultado)"
                if (Test-Path -LiteralPath $p.arquivo) { Lock-ArquivoBaixado $p.arquivo "O $MotorDefender encontrou ameaca dentro do compactado com senha" | Out-Null }
                Show-Alerta 'WebGuardian: ameaca no compactado' "$([IO.Path]::GetFileName($p.arquivo)): $($p.resultado)"
            } elseif ($falha.Count -and "$($falha[0])" -match '\|senha errada$') { $p.resultado = 'Senha errada. Tente de novo pela aba Defender.' }
            elseif ($falha.Count) { $p.estado = 'erro'; $p.resultado = "Nao deu para abrir: $(("$($falha[0])" -split '\|', 2)[1] -replace '^erro:', '')" }
            else { $p.estado = 'limpo'; $p.resultado = "Nenhuma ameaca: $($c.Internos) arquivo(s) de dentro conferidos com a base do $MotorDefender." }
            Save-Protegidos $lista
            Write-Log 'INFO' "Compactado com senha #$($p.id) ($($p.arquivo)): $($p.resultado)"
        }
        return
    }
    if ($script:FilaSenha.Count) {
        $id = [int]$script:FilaSenha[0]; $script:FilaSenha.RemoveAt(0)
        $m = Start-ConferirComSenha $id
        if ($m -match 'instale o WinRAR') { $script:FilaSenha.Clear(); Show-Alerta 'WebGuardian: compactados com senha' 'Ficaram compactados com senha sem conferir. Instale o WinRAR para o WebGuardian poder abrir com a senha.' }
    }
}

function Step-VarreduraAutomatica {
    # Verificação rápida AUTOMÁTICA uma vez por dia, em segundo plano, sem abrir nada (20 min depois de ligar)
    if ((Get-Date) -lt $script:ProxVarreduraAuto) { return }
    $script:ProxVarreduraAuto = (Get-Date).AddHours(1)
    $ultima = [datetime]::MinValue
    if (Test-Path $ArqVarreduraAuto) { try { $ultima = [datetime]::ParseExact((Get-Content $ArqVarreduraAuto -Raw).Trim(), 'yyyy-MM-dd HH:mm:ss', $null) } catch { } }
    if (((Get-Date) - $ultima).TotalHours -lt 24) { return }
    if ($script:Varredura -and -not $script:Varredura.Fim) { return }
    $agora = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    # Sempre a verificação PRÓPRIA do WebGuardian: não aproveita a que o Defender fez sozinho (pedido do Luiz, 30/11/2026)
    Set-Content $ArqVarreduraAuto $agora -Encoding ASCII
    Start-Varredura 'rapida' -Auto | Out-Null
}
$script:ProxVarreduraAuto = (Get-Date).AddMinutes(20)

# --------------------------- Suspender processo ---------------------------
if (-not ('Guardiao.Proc' -as [type])) {
    Add-Type -Namespace Guardiao -Name Proc -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, int pid);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h);
[DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr h);
public static bool Suspend(int pid){ IntPtr h=OpenProcess(0x0800,false,pid); if(h==IntPtr.Zero)return false; int r=NtSuspendProcess(h); CloseHandle(h); return r==0; }
public static bool Resume(int pid){ IntPtr h=OpenProcess(0x0800,false,pid); if(h==IntPtr.Zero)return false; int r=NtResumeProcess(h); CloseHandle(h); return r==0; }
'@
}

# ------------------------------ Ações de isolamento -----------------------
function Block-Ip([string]$Ip, [string]$Motivo) {
    $nome = "Guardiao - IP $Ip"
    if (Get-NetFirewallRule -DisplayName "$nome*" -ErrorAction SilentlyContinue) { return }
    if ($SomenteAlertar) { Test-Alerta 'IP' $Ip $Motivo; return }
    New-NetFirewallRule -DisplayName "$nome (entrada)" -Group $GrupoFirewall -Direction Inbound  -RemoteAddress $Ip -Action Block | Out-Null
    New-NetFirewallRule -DisplayName "$nome (saida)"   -Group $GrupoFirewall -Direction Outbound -RemoteAddress $Ip -Action Block | Out-Null
    Add-Quarentena 'IP' $Ip $Motivo @{ Regra = $nome }
}

function Test-ProcessoProtegido([int]$ProcId) {
    # Nunca congelar o antivírus nem o Vigia: os três trabalham juntos (Defender, WebGuardian e Vigia)
    if ($ProcId -le 4 -or $ProcId -eq $PID) { return $true }
    foreach ($s in 'WinDefend', 'WdNisSvc', 'MDCoreSvc', 'Sense', 'SecurityHealthService', 'wscsvc') {
        try { $sv = Get-CimInstance Win32_Service -Filter "Name='$s'" -ErrorAction Stop; if ($sv -and [int]$sv.ProcessId -eq $ProcId) { return $true } } catch { }
    }
    try { $pr = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcId" -ErrorAction Stop; if ("$($pr.CommandLine)" -like '*\GuardiaoVigia\Vigia.ps1*') { return $true } } catch { }
    return $false
}

function Lock-Processo([int]$ProcId, [string]$Caminho, [string]$Motivo) {
    if (Test-ProcessoProtegido $ProcId) { Write-Log 'ALERTA' "Processo $ProcId ($Caminho) NAO foi congelado: e do antivirus ou do Vigia. Motivo apontado: $Motivo"; return }
    if ($SomenteAlertar) { Test-Alerta 'Processo' "$Caminho (PID $ProcId)" $Motivo; return }
    $ok = [Guardiao.Proc]::Suspend($ProcId)
    $regra = "Guardiao - Programa $([IO.Path]::GetFileName($Caminho)) $ProcId"
    New-NetFirewallRule -DisplayName $regra -Group $GrupoFirewall -Direction Outbound -Program $Caminho -Action Block | Out-Null
    New-NetFirewallRule -DisplayName "$regra (entrada)" -Group $GrupoFirewall -Direction Inbound -Program $Caminho -Action Block | Out-Null
    Add-Quarentena 'Processo' "$Caminho (PID $ProcId)" "$Motivo (suspenso: $ok)" @{ Pid = $ProcId; Caminho = $Caminho; Regra = $regra }
    Start-ScanDefender $Caminho
}

function Lock-Usuario([string]$Nome, [string]$Motivo) {
    if ($Nome -eq $env:USERNAME) { Test-Alerta 'Usuario' $Nome "$Motivo (e voce; nao isolado)"; return }
    if ($SomenteAlertar) { Test-Alerta 'Usuario' $Nome $Motivo; return }
    try { Disable-LocalUser -Name $Nome -ErrorAction Stop } catch { Test-Alerta 'Usuario' $Nome "$Motivo (falha ao desativar: $_)"; return }
    Add-Quarentena 'Usuario' $Nome $Motivo @{ Nome = $Nome }
}

function Lock-Admin([string]$Sid, [string]$Nome, [string]$Motivo) {
    if ($Nome -like "*\$env:USERNAME" -or $Nome -eq $env:USERNAME) { Test-Alerta 'Administrador' $Nome "$Motivo (e voce; nao isolado)"; return }
    if ($SomenteAlertar) { Test-Alerta 'Administrador' $Nome $Motivo; return }
    try { Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $Sid -ErrorAction Stop } catch { Test-Alerta 'Administrador' $Nome "$Motivo (falha ao remover: $_)"; return }
    Add-Quarentena 'Administrador' $Nome $Motivo @{ Sid = $Sid }
}

function Lock-Servico([string]$Nome, [string]$Exe, [string]$Motivo) {
    if ($SomenteAlertar) { Test-Alerta 'Servico' $Nome $Motivo; return }
    $orig = (Get-CimInstance Win32_Service -Filter "Name='$Nome'" -ErrorAction SilentlyContinue).StartMode
    Stop-Service -Name $Nome -Force -ErrorAction SilentlyContinue
    Set-Service -Name $Nome -StartupType Disabled -ErrorAction SilentlyContinue
    Add-Quarentena 'Servico' $Nome $Motivo @{ Nome = $Nome; InicioOriginal = "$orig"; Exe = $Exe }
    Start-ScanDefender $Exe
}

function Lock-Tarefa($Tarefa, [string]$Exe, [string]$Motivo) {
    $id = "$($Tarefa.TaskPath)$($Tarefa.TaskName)"
    if ($SomenteAlertar) { Test-Alerta 'Tarefa' $id $Motivo; return }
    Disable-ScheduledTask -TaskPath $Tarefa.TaskPath -TaskName $Tarefa.TaskName -ErrorAction SilentlyContinue | Out-Null
    Add-Quarentena 'Tarefa' $id $Motivo @{ TaskPath = $Tarefa.TaskPath; TaskName = $Tarefa.TaskName; Exe = $Exe }
    Start-ScanDefender $Exe
}

function Lock-Run([string]$Chave, [string]$Nome, [string]$Valor, [string]$Motivo) {
    if ($SomenteAlertar) { Test-Alerta 'Inicializacao' "$Chave\$Nome" $Motivo; return }
    Remove-ItemProperty -Path $Chave -Name $Nome -ErrorAction SilentlyContinue
    Add-Quarentena 'Inicializacao' "$Chave\$Nome" $Motivo @{ Chave = $Chave; Nome = $Nome; Valor = $Valor }
    Start-ScanDefender (Get-ExeDeComando $Valor)
}

# ------------------------- Liberar / Apagar / Confirmar -------------------
function Undo-Item($Item) {
    $d = $Item.Desfazer
    switch ($Item.Tipo) {
        'IP'            { Get-NetFirewallRule -DisplayName "$($d.Regra)*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
        'Processo'      { [Guardiao.Proc]::Resume([int]$d.Pid) | Out-Null
                          Get-NetFirewallRule -DisplayName "$($d.Regra)*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
        'Usuario'       { Enable-LocalUser -Name $d.Nome }
        'Administrador' { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $d.Sid }
        'Servico'       { $t = switch ($d.InicioOriginal) { 'Auto' { 'Automatic' } 'Disabled' { 'Disabled' } default { 'Manual' } }
                          Set-Service -Name $d.Nome -StartupType $t }
        'Tarefa'        { Enable-ScheduledTask -TaskPath $d.TaskPath -TaskName $d.TaskName | Out-Null }
        'Inicializacao' { New-ItemProperty -Path $d.Chave -Name $d.Nome -Value $d.Valor -PropertyType String -Force | Out-Null }
        'Arquivo'       { # devolve o download para onde estava (sem sobrescrever outro arquivo com o mesmo nome)
                          $dest = $d.Original
                          if (Test-Path -LiteralPath $dest) { $dest = Join-Path (Split-Path $dest) ("{0} (liberado){1}" -f [IO.Path]::GetFileNameWithoutExtension($dest), [IO.Path]::GetExtension($dest)) }
                          Move-Item -LiteralPath $d.Guardado -Destination $dest -ErrorAction Stop
                          # você decidiu liberar: o vigia de downloads não deve isolá-lo de novo
                          $it = Get-Item -LiteralPath $dest -ErrorAction SilentlyContinue
                          if ($it -and $script:DownloadsVistos) { $script:DownloadsVistos["$dest|$($it.Length)|$($it.LastWriteTimeUtc.Ticks)"] = $true } }
        'Ameaca'        { # Você decidiu que era alarme falso: o Defender passa a PERMITIR essa ameaça neste PC
                          # (como o "Permitir no dispositivo" da Segurança do Windows) e devolve o arquivo da quarentena dele
                          Add-MpPreference -ThreatIDDefaultAction_Ids ([int64]$d.ThreatID) -ThreatIDDefaultAction_Actions Allow -ErrorAction Stop
                          $volta = @()
                          foreach ($a in @($d.Arquivos)) {
                              if (-not $a -or (Test-Path -LiteralPath $a)) { continue }
                              & $MpCmdRun -Restore -Name "$($d.Nome)" -FilePath "$a" 2>&1 | Out-Null
                              if (-not (Test-Path -LiteralPath $a)) { & $MpCmdRun -Restore -Name "$($d.Nome)" 2>&1 | Out-Null }
                              if (Test-Path -LiteralPath $a) { $volta += [IO.Path]::GetFileName($a) }
                          }
                          if ($volta.Count) { return "ameaca permitida no Defender e arquivo devolvido ($($volta -join ', '))" }
                          return 'ameaca permitida no Defender (nao havia copia na quarentena para devolver)' }
        # Mudanças de configuração revertidas pelo WebGuardian: Liberar = aceitar a mudança (aplica de novo)
        'Proxy'         { Set-ConfigProxy $d.Novo; Update-BaseConfig; return 'proxy novo aceito e aplicado' }
        'Hosts'         { Copy-Item -LiteralPath $d.Novo -Destination $ArqHosts -Force -ErrorAction Stop; Update-BaseConfig; return 'arquivo hosts novo aceito e aplicado' }
        'RDP'           { Set-ItemProperty -Path $ChaveRdp -Name fDenyTSConnections -Value 0 -ErrorAction Stop; Update-BaseConfig; return 'acesso remoto (RDP) ligado' }
        'DNS'           { Set-DnsInterface $d.Interface $d.Novo; Update-BaseConfig; return "DNS novo aceito ($($d.Novo))" }
        'Firewall'      { Enable-NetFirewallRule -Name $d.Regra -ErrorAction Stop; return 'regra de firewall reativada' }
    }
}

function Remove-ArquivoSeguro([string]$Caminho) {
    # Nunca apaga arquivos do Windows / Arquivos de Programas nem arquivos com assinatura válida
    if ([string]::IsNullOrWhiteSpace($Caminho) -or -not (Test-Path -LiteralPath $Caminho)) { return 'arquivo ja nao existe' }
    $protegidas = @($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
    foreach ($p in $protegidas) { if ($Caminho -like "$p\*") { return "arquivo de sistema preservado ($Caminho)" } }
    try { if ((Get-AuthenticodeSignature -LiteralPath $Caminho).Status -eq 'Valid') { return "arquivo assinado preservado ($Caminho)" } } catch { }
    try { Remove-Item -LiteralPath $Caminho -Force -ErrorAction Stop; return "arquivo apagado ($Caminho)" }
    catch { return "nao foi possivel apagar $Caminho - rode a verificacao do Defender ($_)" }
}

function Remove-Ameaca($Item) {
    $d = $Item.Desfazer
    switch ($Item.Tipo) {
        'IP'            { return 'IP mantido bloqueado permanentemente' }
        'Administrador' { return 'conta mantida fora dos Administradores' }
        'Usuario'       { Remove-LocalUser -Name $d.Nome -ErrorAction Stop; return "usuario $($d.Nome) excluido" }
        'Processo'      { Stop-Process -Id ([int]$d.Pid) -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 800
                          return "processo encerrado; $(Remove-ArquivoSeguro $d.Caminho)" }
        'Servico'       { $exe = $d.Exe
                          if (-not $exe) { $exe = Get-ExeDeComando (Get-CimInstance Win32_Service -Filter "Name='$($d.Nome)'" -ErrorAction SilentlyContinue).PathName }
                          Stop-Service -Name $d.Nome -Force -ErrorAction SilentlyContinue
                          sc.exe delete $d.Nome | Out-Null
                          return "servico removido; $(Remove-ArquivoSeguro $exe)" }
        'Tarefa'        { Unregister-ScheduledTask -TaskPath $d.TaskPath -TaskName $d.TaskName -Confirm:$false -ErrorAction SilentlyContinue
                          return "tarefa excluida; $(Remove-ArquivoSeguro $d.Exe)" }
        'Inicializacao' { return "entrada ja removida; $(Remove-ArquivoSeguro (Get-ExeDeComando $d.Valor))" }
        'Arquivo'       { Remove-Item -LiteralPath $d.Guardado -Force -ErrorAction Stop; return "download suspeito apagado ($([IO.Path]::GetFileName($d.Original)))" }
        'Ameaca'        { # Ameaça ATIVA: o Defender remove. Já na quarentena dele: fica presa lá, criptografada (inofensiva).
                          $ativa = @(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.IsActive -and "$($_.ThreatID)" -eq "$($d.ThreatID)" }).Count -gt 0
                          if ($ativa) { Remove-MpThreat -ErrorAction SilentlyContinue }
                          $extra = @()
                          foreach ($a in @($d.Arquivos)) {
                              if (-not $a -or -not (Test-Path -LiteralPath $a)) { continue }
                              $extra += (Remove-ArquivoSeguro $a)
                              Start-ScanDefender $a   # em segundo plano: o monitor não fica travado esperando
                          }
                          $txt = 'ameaca eliminada: fica presa na quarentena do Defender (criptografada, nao roda) ate ele apagar sozinho'
                          if ($ativa) { $txt = 'ameaca ativa removida pelo Defender' }
                          if ($extra.Count) { $txt += '; ' + ($extra -join '; ') }
                          return $txt }
        'Proxy'         { return 'mudanca de proxy mantida desfeita' }
        'Hosts'         { return 'mudanca no arquivo hosts mantida desfeita' }
        'RDP'           { return 'acesso remoto (RDP) mantido desligado' }
        'DNS'           { return 'DNS mantido como antes' }
        'Firewall'      { Remove-NetFirewallRule -Name $d.Regra -ErrorAction SilentlyContinue; return 'regra de firewall removida' }
    }
    return 'nada a fazer'
}

function Invoke-AcaoItem([string]$Acao, [string]$Id) {
    $itens = @(Get-Quarentena); $msgs = @()
    foreach ($i in $itens) {
        $alvoOk = ($Id -eq 'todos' -or "$($i.Id)" -eq $Id)
        if (-not $alvoOk -or $i.Estado -ne 'ISOLADO') { continue }
        try {
            switch ($Acao) {
                'liberar'   { $u = @(Undo-Item $i) | Where-Object { $_ -is [string] } | Select-Object -Last 1
                              $i.Estado = 'LIBERADO'; $r = 'isolamento desfeito'; if ($u) { $r = $u }
                              # Você disse que o programa é seguro: com assinatura válida ou fonte conhecida, ele entra na lista de
                              # confiáveis por 30 dias (só ESTE arquivo, pelo SHA-256); sem, vale só desta vez
                              # (na lista de exceções: já vale para sempre enquanto for o mesmo arquivo)
                              $exeConf = Get-ExeDoItem $i
                              if ($exeConf -and (Test-Excecao $exeConf)) { $r += '; programa na sua lista de excecoes' }
                              elseif ($exeConf -and -not (Get-SeloConfianca $exeConf) -and ($pgLib = Approve-ProgramaDoArquivo "$exeConf" "Liberado por voce (#$($i.Id) $($i.Tipo))")) { $r += "; o programa $($pgLib.nome) ficou aprovado por $DiasConfianca dias"; $eLib = Add-ArquivoPrograma $pgLib "$exeConf" '' $null; if ($eLib -and -not (Test-ArquivoPassa $eLib)) { [void](Set-ArquivoAceito "$exeConf") } }
                              elseif ("$($i.Tipo)" -eq 'Arquivo') { try { if (Set-ArquivoAceito "$($i.Desfazer.Original)") { $r += '; arquivo aceito neste programa' } } catch { } }
                              elseif ($exeConf) { try { $rc = Add-Confiavel "$exeConf" "Liberado por voce (#$($i.Id) $($i.Tipo))"; if ($rc) { $r += "; $rc" } } catch { } } }
                'apagar'    { $r = Remove-Ameaca $i; $i.Estado = 'APAGADO' }
                'confirmar' { $i.Estado = 'AMEACA CONFIRMADA'; $r = 'mantido isolado' }
            }
            Write-Log 'INFO' "$Acao #$($i.Id) [$($i.Tipo)] $($i.Alvo): $r"
            $msgs += "#$($i.Id): $r"
        } catch { $msgs += "#$($i.Id): ERRO - $_" }
    }
    Save-Quarentena $itens
    if (-not $msgs.Count) { $msgs = @('Nenhum item pendente com esse numero.') }
    return ($msgs -join "`n")
}

function Invoke-IsolarRede {
    $placas = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    if (-not $placas.Count) { return 'Nenhuma placa de rede ativa.' }
    ConvertTo-Json -InputObject @($placas.Name) | Set-Content $ArqRede -Encoding UTF8
    $placas | Disable-NetAdapter -Confirm:$false
    Write-Log 'CRITICO' "REDE ISOLADA: placas desligadas: $($placas.Name -join ', ')"
    return "Computador desconectado da rede ($($placas.Name -join ', '))."
}
function Invoke-RestaurarRede {
    if (Test-Path $ArqRede) {
        $placas = Get-Content $ArqRede -Raw | ConvertFrom-Json   # ver nota em Get-Quarentena
        foreach ($n in @($placas)) { Enable-NetAdapter -Name $n -Confirm:$false }
        Remove-Item $ArqRede
    } else { Get-NetAdapter -Physical | Enable-NetAdapter -Confirm:$false }
    Write-Log 'INFO' 'Rede restaurada'
    return 'Rede reconectada.'
}

# ------------------------------ Verificações ------------------------------
function Get-DadosEvento($Evento) {
    $h = @{}
    foreach ($d in ([xml]$Evento.ToXml()).Event.EventData.Data) { $h[$d.Name] = $d.'#text' }
    return $h
}

$script:EventosVistos = New-Object 'System.Collections.Generic.HashSet[string]'
$script:Falhas = @{}

# ===================== SESSÕES: a atividade começa do zero a cada PC ligado =====================
# Ao ligar o PC, a atividade da sessão anterior é ARQUIVADA (não apagada) em C:\ProgramData\Guardiao\sessoes
# e o WebGuardian relê o registro de segurança desde a hora em que o PC ligou, para mostrar quem entrou na máquina.
$ArqSessao    = Join-Path $Pasta 'sessao.json'
$PastaSessoes = Join-Path $Pasta 'sessoes'
$script:InicioSessao = $null; $script:NovaSessao = $false
$script:EntradasVistas = @{}

function Get-HoraLigado {
    try { return (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime }
    catch { return (Get-Date).AddMilliseconds(-[Environment]::TickCount) }
}

function Start-SessaoAtividade {
    $boot = Get-HoraLigado
    $script:InicioSessao = $boot
    $anterior = $null
    if (Test-Path $ArqSessao) { try { $anterior = (Get-Content $ArqSessao -Raw | ConvertFrom-Json).boot } catch { } }
    $mesma = $false
    if ($anterior) {   # tolerância de 2 min: o Windows às vezes ajusta a hora de boot em alguns segundos
        try { $mesma = [Math]::Abs(([datetime]::ParseExact($anterior, 'yyyy-MM-dd HH:mm:ss', $null) - $boot).TotalMinutes) -lt 2 } catch { }
    }
    if ($mesma) { $script:NovaSessao = $false; return }
    $script:NovaSessao = $true
    if ((Test-Path $ArqLog) -and (Get-Item $ArqLog).Length -gt 0) {
        New-Item -ItemType Directory -Force -Path $PastaSessoes | Out-Null
        $rotulo = (Get-Item $ArqLog).LastWriteTime.ToString('yyyy-MM-dd_HH-mm')
        if ($anterior) { $rotulo = ($anterior -replace ':', '-') -replace ' ', '_' }
        Move-Item $ArqLog (Join-Path $PastaSessoes "atividade_ligado-em_$rotulo.log") -Force
        # guarda as 30 sessões mais recentes
        Get-ChildItem $PastaSessoes -Filter 'atividade_*.log' | Sort-Object LastWriteTime -Descending | Select-Object -Skip 30 | Remove-Item -Force
    }
    @{ boot = $boot.ToString('yyyy-MM-dd HH:mm:ss') } | ConvertTo-Json | Set-Content $ArqSessao -Encoding UTF8
}

function Get-InfoSessao {
    $n = 0; if (Test-Path $PastaSessoes) { $n = @(Get-ChildItem $PastaSessoes -Filter 'atividade_*.log').Count }
    $ini = ''; if ($script:InicioSessao) { $ini = $script:InicioSessao.ToString('yyyy-MM-dd HH:mm:ss') }
    return @{ inicio = $ini; anteriores = $n }
}

$NomesEntrada = @{ 2 = 'entrou no Windows (no próprio PC)'; 7 = 'desbloqueou a tela'; 11 = 'entrou no Windows (senha salva no PC)' }

function Write-Entrada($Evento, $Dados) {
    # Registra quem entrou na máquina (logon local, desbloqueio, senha salva), sem repetir eventos gêmeos do Windows
    $tipo = [int]$Dados.LogonType
    if (-not $NomesEntrada.ContainsKey($tipo) -or "$($Dados.TargetUserSid)" -notlike 'S-1-5-21-*') { return }
    $quem = "$($Dados.TargetDomainName)\$($Dados.TargetUserName)"
    $chave = "$quem|$tipo"
    if (-not $script:EntradasVistas.ContainsKey($chave)) { $script:EntradasVistas[$chave] = New-Object System.Collections.ArrayList }
    foreach ($t in $script:EntradasVistas[$chave]) { if ([Math]::Abs(($Evento.TimeCreated - $t).TotalSeconds) -lt 120) { return } }
    [void]$script:EntradasVistas[$chave].Add($Evento.TimeCreated)
    Write-Log 'INFO' "[Entrada] $quem $($NomesEntrada[$tipo])" $Evento.TimeCreated
}

function Write-SenhaErrada($Evento, $Dados) {
    # Senha errada digitada no próprio PC (tela de entrada / desbloqueio)
    $tipo = [int]$Dados.LogonType
    if (@(2, 7, 11) -notcontains $tipo) { return }
    $quem = "$($Dados.TargetDomainName)\$($Dados.TargetUserName)"
    $chave = "falha|$quem"
    if (-not $script:EntradasVistas.ContainsKey($chave)) { $script:EntradasVistas[$chave] = New-Object System.Collections.ArrayList }
    foreach ($t in $script:EntradasVistas[$chave]) { if ([Math]::Abs(($Evento.TimeCreated - $t).TotalSeconds) -lt 30) { return } }
    [void]$script:EntradasVistas[$chave].Add($Evento.TimeCreated)
    if (@('-', '') -contains "$($Dados.TargetUserName)") {
        # o Windows não informa a conta quando o PIN, a digital ou o rosto não são reconhecidos
        Write-Log 'ALERTA' '[Entrada] Tentativa de entrada recusada no próprio PC (sem nome de usuário: costuma ser PIN, digital ou rosto não reconhecido)' $Evento.TimeCreated
    } else {
        Write-Log 'ALERTA' "[Entrada] Senha errada ao entrar no Windows como $quem" $Evento.TimeCreated
    }
}

function Get-EventosNovos([string]$Log, [int[]]$Ids, [datetime]$Desde) {
    $ev = Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Ids; StartTime = $Desde } -ErrorAction SilentlyContinue
    foreach ($e in @($ev)) {
        if ($null -eq $e) { continue }
        if ($script:EventosVistos.Add("$Log-$($e.RecordId)")) { $e }
    }
}

function Test-Logons([datetime]$Desde) {
    # em ordem cronológica (o Windows devolve do mais novo para o mais antigo)
    foreach ($e in @(Get-EventosNovos 'Security' @(4624, 4625, 4720, 4732, 1102) $Desde | Sort-Object TimeCreated)) {
        $d = Get-DadosEvento $e
        switch ($e.Id) {
            4625 {
                $ip = "$($d.IpAddress)"
                Write-SenhaErrada $e $d
                if ($Config.IPsConfiaveis -contains $ip) { break }
                if (-not $script:Falhas.ContainsKey($ip)) { $script:Falhas[$ip] = New-Object System.Collections.ArrayList }
                [void]$script:Falhas[$ip].Add($e.TimeCreated)
                $limite = (Get-Date).AddMinutes(-$Config.JanelaFalhasMin)
                $recentes = @($script:Falhas[$ip] | Where-Object { $_ -gt $limite })
                $script:Falhas[$ip] = [System.Collections.ArrayList]$recentes
                if ($recentes.Count -ge $Config.LimiteFalhasLogon) {
                    Block-Ip $ip "$($recentes.Count) senhas erradas em $($Config.JanelaFalhasMin) min (usuario: $($d.TargetUserName))"
                }
            }
            4624 {
                $tipo = [int]$d.LogonType; $ip = "$($d.IpAddress)"
                Write-Entrada $e $d
                if (($tipo -eq 10 -or $tipo -eq 3) -and -not (Test-IpPrivado $ip)) {
                    Block-Ip $ip "Logon remoto (tipo $tipo) BEM-SUCEDIDO de IP externo como $($d.TargetDomainName)\$($d.TargetUserName)"
                } elseif ($tipo -eq 10 -and -not ($Config.IPsConfiaveis -contains $ip)) {
                    Test-Alerta 'Area de Trabalho Remota' $ip "Logon RDP como $($d.TargetUserName)"
                }
            }
            4720 { Lock-Usuario $d.TargetUserName "Usuario criado por $($d.SubjectUserName)" }
            4732 {
                if ($d.TargetSid -eq 'S-1-5-32-544') {
                    $nome = $d.MemberSid
                    try { $nome = (New-Object System.Security.Principal.SecurityIdentifier $d.MemberSid).Translate([System.Security.Principal.NTAccount]).Value } catch { }
                    Lock-Admin $d.MemberSid $nome "Adicionado aos Administradores por $($d.SubjectUserName)"
                }
            }
            1102 { Write-Log 'CRITICO' "Log de seguranca foi APAGADO por $($d.SubjectUserName)"
                   Show-Alerta 'WebGuardian: CRITICO' 'O log de seguranca foi apagado. Sinal classico de invasor.' }
        }
    }
}

# ------------------ Classificador: ameaça real x item legítimo ------------------
# Decide pela ASSINATURA DIGITAL do que vai rodar (nome e pasta podem ser imitados):
#   'isolar'    -> comando com cara de ataque, ou programa sem assinatura em pasta suspeita
#   'alertar'   -> sem assinatura / desconhecido, ou ferramenta do Windows usada de forma incomum
#   'microsoft' -> programa/componente assinado pela Microsoft (ex.: tarefas SoftLanding)  -> só registro
#   'assinado'  -> assinado por outra empresa conhecida, fora de pasta suspeita            -> só registro
$PadraoAtaque = '(?i)(-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{20,}|frombase64|downloadstring|downloadfile|invoke-webrequest|\biwr\s|\birm\s|invoke-expression|\biex\b|net\.webclient|start-bitstransfer|bitsadmin|certutil.+(-urlcache|-decode)|mshta|-w(indowstyle)?\s+h(idden)?\b.+-e)'
# Endereço remoto nos argumentos: grave só se quem usa é ferramenta de ataque ou programa sem assinatura
$PadraoRemoto = '(?i)(https?://|\\\\[0-9]{1,3}\.[0-9]{1,3}\.)'
# Ferramentas do Windows muito usadas por invasores: assinatura da Microsoft NÃO basta
$Lolbins = @('powershell.exe','pwsh.exe','cmd.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe',
             'msiexec.exe','bitsadmin.exe','certutil.exe','wmic.exe','schtasks.exe','forfiles.exe','msbuild.exe','installutil.exe')

function Resolve-Programa([string]$Exe) {
    # "powershell.exe" sem caminho -> C:\Windows\System32\...
    if ([string]::IsNullOrWhiteSpace($Exe)) { return $null }
    $e = [Environment]::ExpandEnvironmentVariables($Exe.Trim().Trim('"'))
    # Bug B3: formatos de caminho de driver do evento 7045 (\SystemRoot\..., \??\C:\..., System32\drivers\x.sys)
    if ($e.StartsWith('\??\')) { $e = $e.Substring(4) }
    if ($e -match '(?i)^\\SystemRoot\\') { $e = Join-Path $env:SystemRoot $e.Substring(12) }
    elseif ($e -match '(?i)^(System32|SysWOW64)\\') { $e = Join-Path $env:SystemRoot $e }
    if ([IO.Path]::IsPathRooted($e)) { return $e }
    foreach ($d in (Join-Path $env:windir 'System32'), $env:windir, (Join-Path $env:windir 'System32\WindowsPowerShell\v1.0')) {
        $c = Join-Path $d $e; if (Test-Path -LiteralPath $c) { return $c }
        if (-not [IO.Path]::HasExtension($e) -and (Test-Path -LiteralPath "$c.exe")) { return "$c.exe" }
    }
    return $e
}

$script:CacheEditor = @{}
function Get-Editor([string]$Caminho) {
    # 'microsoft' | 'assinado:<empresa>' | 'sem-assinatura' | 'inexistente'
    if ([string]::IsNullOrWhiteSpace($Caminho)) { return 'inexistente' }
    if ($script:CacheEditor.ContainsKey($Caminho)) { return $script:CacheEditor[$Caminho] }
    $r = 'inexistente'
    if (Test-Path -LiteralPath $Caminho -PathType Leaf -ErrorAction SilentlyContinue) {
        $r = 'sem-assinatura'
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $Caminho
            if ($s.Status -eq 'Valid') {
                $subj = "$($s.SignerCertificate.Subject)"
                if ($subj -match 'O=Microsoft Corporation') { $r = 'microsoft' }
                else { $cn = [regex]::Match($subj, 'CN="?([^",]+)').Groups[1].Value; $r = "assinado:$cn" }
            }
        } catch { }
    }
    $script:CacheEditor[$Caminho] = $r
    return $r
}

function Get-DllDoCom([string]$ClassId) {
    # Tarefas do tipo ComHandler não chamam .exe: chamam um componente (CLSID) -> descobre a DLL
    if (-not $ClassId) { return $null }
    foreach ($h in 'HKCU:\SOFTWARE\Classes\CLSID', 'HKLM:\SOFTWARE\Classes\CLSID', 'HKLM:\SOFTWARE\WOW6432Node\Classes\CLSID') {
        foreach ($sub in 'InprocServer32', 'LocalServer32') {
            $k = "$h\$ClassId\$sub"
            if (Test-Path -LiteralPath $k) { return Resolve-Programa (Get-ExeDeComando ((Get-Item -LiteralPath $k).GetValue(''))) }
        }
    }
    return $null
}

function Get-Classificacao([string]$Exe, [string]$Argumentos, [string]$ClassId) {
    # Devolve @{ Nivel; Motivo; Arquivo }
    $texto = "$Exe $Argumentos"
    # O próprio WebGuardian (script em C:\ProgramData\WebGuardian, pasta só de Administradores)
    $proprio = [regex]::Escape((Join-Path $Pasta 'Guardiao.ps1'))
    if ($Argumentos -match "-File\s+`"?$proprio`"?(\s|$)" -and $Argumentos -notmatch $PadraoAtaque) {
        return @{ Nivel = 'microsoft'; Arquivo = $null; Motivo = 'o proprio WebGuardian' } }
    if ($ClassId -and -not $Exe) {
        $dll = Get-DllDoCom $ClassId
        if (-not $dll) { return @{ Nivel = 'microsoft'; Arquivo = $null; Motivo = "componente $ClassId nao registrado (nao executa nada por conta propria)" } }
        $Exe = $dll
    }
    $arq = Resolve-Programa $Exe
    if ($texto -match $PadraoAtaque) { return @{ Nivel = 'isolar'; Arquivo = $arq; Motivo = 'comando com padrao de ataque (download, codigo escondido ou script remoto)' } }
    if (Test-Confiavel $arq) { return @{ Nivel = 'assinado'; Arquivo = $arq; Motivo = 'na sua lista de programas confiaveis' } }
    if (Test-Excecao $arq) { return @{ Nivel = 'assinado'; Arquivo = $arq; Motivo = 'na sua lista de excecoes (programa sem assinatura aprovado por voce)' } }
    if ("$Argumentos" -notmatch $PadraoRemoto -and (Test-ProgramaAprovado $arq)) { return @{ Nivel = 'assinado'; Arquivo = $arq; Motivo = "parte do programa $((Find-Programa $arq).nome), que voce aprovou" } }
    if (Test-Suspeito $arq) { return @{ Nivel = 'isolar'; Arquivo = $arq; Motivo = 'programa sem assinatura em pasta suspeita' } }
    $ed = Get-Editor $arq
    $nome = [IO.Path]::GetFileName("$arq").ToLower()
    if ("$Argumentos" -match $PadraoRemoto) {
        if (($Lolbins -contains $nome) -or $ed -eq 'sem-assinatura' -or $ed -eq 'inexistente') {
            return @{ Nivel = 'isolar'; Arquivo = $arq; Motivo = "$nome buscando algo de um endereco remoto" } }
        return @{ Nivel = 'alertar'; Arquivo = $arq; Motivo = "programa assinado ($ed) usando um endereco remoto; confira se voce reconhece" }
    }
    if ($Lolbins -contains $nome) {
        # Ferramenta do Windows: vale o que ela vai abrir (ex.: "rundll32 pcasvc.dll,..." -> DLL da Microsoft)
        $argsExp = [Environment]::ExpandEnvironmentVariables("$Argumentos")
        $cands = @([regex]::Matches($argsExp, '(?i)"([^"]+?\.(?:dll|exe|ps1|vbs|js|bat|cmd|hta))"|([^\s",;]+?\.(?:dll|exe|ps1|vbs|js|bat|cmd|hta))(?=[\s",;]|$)') |
                   ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value } })
        if ($cands.Count) {
            $eds = @()
            foreach ($cd in $cands) {
                $rc = Resolve-Programa $cd
                if (Test-Suspeito $rc) { return @{ Nivel = 'isolar'; Arquivo = $rc; Motivo = "$nome executando arquivo sem assinatura em pasta suspeita" } }
                $eds += [pscustomobject]@{ Arq = $rc; Ed = (Get-Editor $rc) }
            }
            $ruim = $eds | Where-Object { $_.Ed -eq 'inexistente' -or ($_.Ed -eq 'sem-assinatura' -and -not (Test-ProgramaAprovado $_.Arq)) } | Select-Object -First 1
            if ($ruim) { return @{ Nivel = 'alertar'; Arquivo = $ruim.Arq; Motivo = "$nome executando $($ruim.Arq) ($($ruim.Ed))" } }
            if (-not ($eds | Where-Object { $_.Ed -ne 'microsoft' })) { return @{ Nivel = 'microsoft'; Arquivo = $arq; Motivo = "$nome abrindo componente da Microsoft" } }
            return @{ Nivel = 'assinado'; Arquivo = $arq; Motivo = "$nome abrindo programa assinado" }
        }
        return @{ Nivel = 'alertar'; Arquivo = $arq; Motivo = "uso de $nome (ferramenta comum em ataques); confira se voce reconhece" }
    }
    switch -Wildcard ($ed) {
        'microsoft'   { return @{ Nivel = 'microsoft'; Arquivo = $arq; Motivo = 'assinado pela Microsoft' } }
        'assinado:*'  { return @{ Nivel = 'assinado'; Arquivo = $arq; Motivo = "assinado por $($ed.Substring(9))" } }
        'inexistente' { return @{ Nivel = 'alertar'; Arquivo = $arq; Motivo = 'o arquivo indicado nao existe' } }
        default       { return @{ Nivel = 'alertar'; Arquivo = $arq; Motivo = 'programa sem assinatura digital' } }
    }
}

function Test-Servicos([datetime]$Desde) {
    foreach ($e in Get-EventosNovos 'System' @(7045) $Desde) {
        $d = Get-DadosEvento $e
        $exe = Get-ExeDeComando $d.ImagePath
        $args0 = "$($d.ImagePath)".Substring([Math]::Min("$($d.ImagePath)".Length, "$exe".Length + 2))
        $c = Get-Classificacao $exe $args0 $null
        switch ($c.Nivel) {
            'isolar'  { Lock-Servico $d.ServiceName $c.Arquivo "Servico novo suspeito ($($c.Motivo)): $($d.ImagePath)" }
            'alertar' { Test-Alerta 'Servico novo' $d.ServiceName "$($c.Motivo): $($d.ImagePath)" }
            default   { Write-Log 'INFO' "Servico novo confiavel ($($c.Motivo)): $($d.ServiceName)" }
        }
    }
}

$script:BaseTarefas = @{}; $script:BaseRun = @{}
$ChavesRun = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
)
function Get-EntradasRun {
    foreach ($k in $ChavesRun) {
        $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if (-not $p) { continue }
        foreach ($prop in $p.PSObject.Properties) {
            if ($prop.Name -like 'PS*') { continue }
            [pscustomobject]@{ Chave = $k; Nome = $prop.Name; Valor = "$($prop.Value)" }
        }
    }
}
function Initialize-Base {
    Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $script:BaseTarefas["$($_.TaskPath)$($_.TaskName)"] = $true }
    Get-EntradasRun | ForEach-Object { $script:BaseRun["$($_.Chave)|$($_.Nome)|$($_.Valor)"] = $true }
    Write-Log 'INFO' "Base: $($script:BaseTarefas.Count) tarefas, $($script:BaseRun.Count) entradas de inicializacao"
}
function Test-Persistencia {
    foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue) {
        $id = "$($t.TaskPath)$($t.TaskName)"
        if ($script:BaseTarefas.ContainsKey($id)) { continue }
        $script:BaseTarefas[$id] = $true
        # Uma tarefa pode ter várias ações: vale a MAIS grave
        $pior = $null; $ordem = @{ isolar = 3; alertar = 2; assinado = 1; microsoft = 0 }
        foreach ($acao in @($t.Actions)) {
            $exe = $null; if ($acao.Execute) { $exe = Get-ExeDeComando $acao.Execute }
            $c = Get-Classificacao $exe "$($acao.Arguments)" "$($acao.ClassId)"
            $c.Texto = "$($acao.Execute) $($acao.Arguments) $($acao.ClassId)".Trim()
            if (-not $pior -or $ordem[$c.Nivel] -gt $ordem[$pior.Nivel]) { $pior = $c }
        }
        if (-not $pior) { $pior = @{ Nivel = 'alertar'; Motivo = 'tarefa sem acao'; Arquivo = $null; Texto = '' } }
        switch ($pior.Nivel) {
            'isolar'  { Lock-Tarefa $t $pior.Arquivo "Tarefa agendada nova suspeita ($($pior.Motivo)): $($pior.Texto)" }
            'alertar' { Test-Alerta 'Tarefa nova' $id "$($pior.Motivo): $($pior.Texto)" }
            default   { Write-Log 'INFO' "Tarefa nova confiavel ($($pior.Motivo)): $id" }
        }
    }
    foreach ($r in Get-EntradasRun) {
        $k = "$($r.Chave)|$($r.Nome)|$($r.Valor)"
        if ($script:BaseRun.ContainsKey($k)) { continue }
        $script:BaseRun[$k] = $true
        $exe = Get-ExeDeComando $r.Valor
        $args0 = "$($r.Valor)".Substring([Math]::Min("$($r.Valor)".Length, "$exe".Length + 2))
        $c = Get-Classificacao $exe $args0 $null
        switch ($c.Nivel) {
            'isolar'  { Lock-Run $r.Chave $r.Nome $r.Valor "Inicializacao nova suspeita ($($c.Motivo)): $($r.Valor)" }
            'alertar' { Test-Alerta 'Inicializacao nova' $r.Nome "$($c.Motivo): $($r.Valor)" }
            default   { Write-Log 'INFO' "Inicializacao nova confiavel ($($c.Motivo)): $($r.Nome)" }
        }
    }
}

$script:PidsIsolados = @{}
function Test-Conexoes {
    # Olha: conexões abertas e TENTATIVAS de conexão com a internet, e portas abertas esperando quem vem de fora
    # (porta dos fundos). Rede de casa / do próprio PC não conta.
    $conns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {
        (($_.State -eq 'Established' -or $_.State -eq 'SynSent') -and -not (Test-IpPrivado $_.RemoteAddress)) -or
        ($_.State -eq 'Listen' -and @('0.0.0.0', '::') -contains "$($_.LocalAddress)") })
    foreach ($c in $conns) {
        $procId = [int]$c.OwningProcess
        if ($procId -le 4) { continue }
        $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if (-not $proc -or -not $proc.Path) { continue }
        # O Windows reaproveita números de processo: a chave inclui o programa e a hora em que ele começou
        $inicio = ''; try { $inicio = $proc.StartTime.Ticks } catch { }
        $chave = "$procId|$($proc.Path)|$inicio"
        if ($script:PidsIsolados.ContainsKey($chave)) { continue }
        if (Test-Suspeito $proc.Path) {
            $script:PidsIsolados[$chave] = $true
            $oque = "conectado a $($c.RemoteAddress):$($c.RemotePort)"
            if ($c.State -eq 'SynSent') { $oque = "tentando conectar a $($c.RemoteAddress):$($c.RemotePort)" }
            if ($c.State -eq 'Listen') { $oque = "com a porta $($c.LocalPort) aberta esperando conexões de fora (possível porta dos fundos)" }
            Lock-Processo $procId $proc.Path "Programa sem assinatura em pasta suspeita $oque"
        }
    }
}

$script:UltimaChecagemDefender = Get-Date
$script:AvisouDefenderOff = $false
function Test-Defender {
    try {
        $st = Get-MpComputerStatus -ErrorAction Stop
        if (-not $st.RealTimeProtectionEnabled -or -not $st.AntivirusEnabled) {
            $outro = Get-OutroAntivirus
            if ($outro -and $outro.Ligado) {
                # Normal: o Windows desliga o Defender quando outro antivírus (Avast, AVG, Norton...) está ligado
                if ($script:AvisouDefenderOff -ne "outro:$($outro.Nome)") {
                    Write-Log 'INFO' "Antivirus ativo deste PC: $($outro.Nome). O Windows desliga o tempo real do Defender quando outro antivirus esta ligado (normal)."
                    $script:AvisouDefenderOff = "outro:$($outro.Nome)"
                }
                if (-not $outro.EmDia -and -not $script:AvisouOutroVelho) {
                    Write-Log 'ALERTA' "A base de ameacas do $($outro.Nome) esta desatualizada. Abra o $($outro.Nome) e atualize."
                    $script:AvisouOutroVelho = $true
                } elseif ($outro.EmDia) { $script:AvisouOutroVelho = $false }
            } elseif ($script:AvisouDefenderOff -ne 'desligado') {
                $quem = 'O Windows Defender foi desligado! Religue em Seguranca do Windows.'
                $msg = 'Protecao em tempo real do Defender esta DESLIGADA'
                if ($outro) { $quem = "Nenhum antivirus esta ligado: o $($outro.Nome) e o Defender estao desligados."; $msg = "NENHUM antivirus ligado: $($outro.Nome) desligado e Defender desligado" }
                Write-Log 'CRITICO' $msg
                Show-Alerta 'WebGuardian: CRITICO' $quem
                $script:AvisouDefenderOff = 'desligado'
            }
        } else { $script:AvisouDefenderOff = $false }
        foreach ($t in Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt $script:UltimaChecagemDefender }) {
            # Com arquivo: vira decisão (abaixo). Só na memória (AMSI, script bloqueado): não há arquivo para decidir, só alerta.
            if (-not @(Get-ArquivosDeteccao $t).Count) { Test-Alerta 'Defender bloqueou ameaca' "$($t.Resources -join ', ')" "Bloqueada na memoria antes de rodar (ThreatID $($t.ThreatID))" }
        }
        $script:UltimaChecagemDefender = Get-Date
        try { Sync-DecisoesDefender | Out-Null } catch { Write-Log 'INFO' "Erro ao trazer as deteccoes do Defender para as decisoes: $_" }
    } catch { }
}

# ===================== CONFIRMAÇÃO PELO WINDOWS (ações sensíveis) =====================
# Aberta pelo PRÓPRIO monitor, que roda como Administrador. O Windows não deixa um programa comum clicar nem
# digitar numa janela de Administrador: um vírus que consiga a chave do painel não consegue confirmar sozinho.
function Confirm-NoWindows([string]$Titulo, [string]$Texto) {
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $f = New-Object System.Windows.Forms.Form
        $f.Text = 'WebGuardian - confirme'; $f.TopMost = $true; $f.StartPosition = 'CenterScreen'
        $f.FormBorderStyle = 'FixedDialog'; $f.MinimizeBox = $false; $f.MaximizeBox = $false; $f.ShowInTaskbar = $true
        $f.ClientSize = New-Object System.Drawing.Size(520, 250); $f.Font = New-Object System.Drawing.Font('Segoe UI', 10)
        $f.Icon = [System.Drawing.SystemIcons]::Shield
        $lb = New-Object System.Windows.Forms.Label
        $lb.Text = "$Titulo`n`n$Texto`n`nSe nao foi voce quem pediu isso agora no painel do WebGuardian, clique em Cancelar."
        $lb.SetBounds(18, 14, 484, 180); $f.Controls.Add($lb)
        $ok = New-Object System.Windows.Forms.Button; $ok.Text = 'Confirmar'; $ok.SetBounds(292, 204, 104, 32)
        $ok.DialogResult = [System.Windows.Forms.DialogResult]::Yes; $f.Controls.Add($ok)
        $no = New-Object System.Windows.Forms.Button; $no.Text = 'Cancelar'; $no.SetBounds(404, 204, 98, 32)
        $no.DialogResult = [System.Windows.Forms.DialogResult]::Cancel; $f.Controls.Add($no)
        $f.AcceptButton = $no; $f.CancelButton = $no   # Enter e Esc cancelam: confirmar exige clicar
        $t = New-Object System.Windows.Forms.Timer; $t.Interval = 60000   # sem resposta em 1 minuto: cancela
        $t.add_Tick({ $f.DialogResult = [System.Windows.Forms.DialogResult]::Cancel }.GetNewClosure()); $t.Start()
        $f.add_Shown({ $f.Activate(); $no.Focus() }.GetNewClosure())
        [console]::Beep(900, 200)
        $r = $f.ShowDialog(); $t.Stop(); $t.Dispose(); $f.Dispose()
        return ($r -eq [System.Windows.Forms.DialogResult]::Yes)
    } catch { Write-Log 'ALERTA' "Confirmacao do Windows falhou: $_"; return $false }
}
function Get-TextoConfirmacao([string]$Acao, [string]$Id, $Valor = $null) {
    # Devolve o texto da confirmação, ou $null se a ação não precisa dela
    switch ($Acao) {
        # Agente: tudo o que DIMINUI a proteção passa pela janela do Windows (um vírus com a chave do painel não consegue)
        'agenteDesfazer' {
            $x = @((Get-Agente).acoes | Where-Object { $_.id -eq $Id -and $_.estado -eq 'ativa' }) | Select-Object -First 1
            if ($x) { return "Desfazer a acao automatica do agente?`n$($x.acao) ($($x.alvo))" } }
        'agenteModo'    { if ("$Valor" -eq 'sugere') { return 'Mudar o agente para "So sugere"? Ele deixa de agir sozinho em emergencias.' } }
        'agenteRegra'   { if (-not ($Valor -eq $true -or "$Valor" -eq 'true') -and $RegrasAgente.Contains($Id)) { return "Desligar a regra de emergencia do agente?`n$($RegrasAgente[$Id].nome)" } }
        'agentePausar'  { return 'Pausar o agente de IA? As analises e as acoes automaticas dele param (o WebGuardian continua protegendo).' }
        'liberar' {
            $alvo = @(Get-Quarentena | Where-Object { $_.Estado -eq 'ISOLADO' -and ($Id -eq 'todos' -or "$($_.Id)" -eq $Id) })
            if (-not $alvo.Count) { return $null }
            $lista = ($alvo | Select-Object -First 4 | ForEach-Object { "#$($_.Id) $($_.Tipo): $($_.Alvo)" }) -join "`n"
            if ($alvo.Count -gt 4) { $lista += "`n... e mais $($alvo.Count - 4)" }
            return "Liberar $($alvo.Count) item(ns) isolado(s)?`n$lista" }
        'excecao' {
            # Exceção diminui a proteção de vez (para este arquivo): só com a janela do Windows
            $i = @(Get-Quarentena | Where-Object { "$($_.Id)" -eq $Id -and "$($_.Estado)" -in 'ISOLADO', 'LIBERADO' }) | Select-Object -First 1
            if (-not $i) { return $null }
            $exe = Get-ExeDoItem $i
            if (-not $exe) { return $null }
            $lib = ''; if ("$($i.Estado)" -eq 'ISOLADO') { $lib = "`nO item #$($i.Id) tambem sera liberado." }
            return "Colocar este programa SEM assinatura na lista de excecoes?`n$exe`nEle deixa de ser isolado e perguntado enquanto for este mesmo arquivo.$lib" }
        'restaurarRede' { return 'Reconectar este PC a internet (religar Wi-Fi e cabo)?' }
        'pua'   { if ($Id -ne 'ligar') { return 'Desligar o BLOQUEIO de aplicativos indesejados do Defender (voltar ao modo so registro)?' } }
        'nuvem' { if ($Id -ne 'alto') { return 'Baixar o bloqueio na nuvem do Defender para o nivel padrao?' } }
        # Reiniciar o PC e esconder listas também passam pela janela do Windows (antes só o painel confirmava)
        'scanOffline'     { return "Reiniciar o computador AGORA para a verificacao offline do Defender?`nSalve seus arquivos antes." }
        'limparAmeacas'   { return "Esconder do painel a lista de ameacas ja detectadas?`n(O historico oficial continua no Defender.)" }
        'limparHistorico' { return "Limpar o historico de itens ja liberados ou apagados?`n(Os pendentes continuam.)" }
        'vigiaResposta' {
            # "Fui eu" deixa o alerta como inofensivo: só com a confirmação do Windows. O Vigia só lembra por 30 dias
            # quando o programa tem assinatura válida (o "selo" da análise); sem ela, vale só para este aviso.
            if ("$Valor" -eq 'sim') {
                $al = $null; try { $al = @(@(Read-JsonVigia 'alertas.json') | Where-Object { $_ -and "$($_.id)" -eq $Id }) | Select-Object -First 1 } catch { }
                $t = 'este aviso'; if ($al) { $t = "$($al.titulo)" }
                $vale = 'Vale so para este aviso: se acontecer de novo, ele pede a sua avaliacao outra vez.'
                if ($al -and [int]$al.programa -and [int]$al.arquivoProg) { $vale = 'Vale para este arquivo, enquanto ele nao for trocado.' }
                elseif ($al -and ([int]$al.programa -or $al.legado)) { $vale = "Vale para o programa inteiro por $DiasConfianca dias: os outros arquivos dele so sao avisados abaixo de $MinConfianca% de confianca." }
                elseif ($al -and "$($al.selo)" -and "$($al.chave)") { $vale = "Ele lembra disso por $DiasConfianca dias ($($al.selo)); depois pergunta de novo." }
                return "Responder FUI EU ao Vigia?`n$t`n$vale"
            } }
        'esquecerCompactado' {
            $p = @(Get-Protegidos | Where-Object { "$($_.id)" -eq $Id }) | Select-Object -First 1
            # Só pede confirmação se ainda estava esperando a senha e o arquivo existe (já conferido ou sumido: sem perguntar)
            if ($p -and $p.estado -eq 'aguardando' -and (Test-Path -LiteralPath "$($p.arquivo)")) { return "Tirar da lista este compactado com senha SEM conferir o que tem dentro?`n$($p.arquivo)" } }
    }
    return $null
}

# Limite de confirmações: cada janela trava o laço do monitor por até 60 s. Um programa com a chave do painel
# poderia pedir sem parar, deixando o monitor parado e cansando você até um clique errado em "Confirmar".
# Por isso: depois de cada pedido não confirmado, novos pedidos são recusados por um tempo que dobra
# (30 s, 60 s, 120 s... até 10 min). Uma confirmação zera a contagem.
$script:ConfRecusas = 0
$script:ConfPausaAte = [datetime]::MinValue
$script:ConfAvisouPausa = $false
function Confirm-AcaoSensivel([string]$Titulo, [string]$Texto, [string]$Origem) {
    $agora = Get-Date
    if ($agora -lt $script:ConfPausaAte) {
        if (-not $script:ConfAvisouPausa) {
            $script:ConfAvisouPausa = $true
            Write-Log 'ALERTA' "Pedido de confirmacao recusado sem abrir janela ($Origem): muitos pedidos nao confirmados seguidos. Pausa ate $($script:ConfPausaAte.ToString('HH:mm:ss'))"
        }
        return 'pausa'
    }
    $ok = Confirm-NoWindows $Titulo $Texto
    if ($ok) { $script:ConfRecusas = 0; $script:ConfPausaAte = [datetime]::MinValue; return 'sim' }
    $script:ConfRecusas++
    $seg = [math]::Min(600, 30 * [math]::Pow(2, $script:ConfRecusas - 1))
    $script:ConfPausaAte = (Get-Date).AddSeconds($seg); $script:ConfAvisouPausa = $false
    if ($script:ConfRecusas -ge 3) {
        Write-Log 'ALERTA' "$($script:ConfRecusas) pedidos seguidos de acao sensivel sem confirmacao ($Origem). Se nao foi voce, algum programa pode estar usando o painel. Novos pedidos ficam recusados por $seg s"
    }
    return 'nao'
}

# ============ TRUQUES DE GOLPE NA CONFIGURAÇÃO: proxy, arquivo hosts, DNS, acesso remoto, firewall ============
# Desviam você para sites falsos ou abrem a porta para o invasor. A mudança é DESFEITA na hora e vira decisão:
# Liberar = aceitar a mudança (aplica de novo); Apagar ameaça = manter desfeita.
$ArqBaseConfig = Join-Path $Pasta 'config_base.json'
$ArqHosts = Join-Path $env:windir 'System32\drivers\etc\hosts'
$ChaveProxy = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$ChaveRdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$ChaveDns = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'
$PastaCopiasConfig = Join-Path $Pasta 'config-copias'

function Get-ConfigProxy {
    $p = Get-ItemProperty -Path $ChaveProxy -ErrorAction SilentlyContinue
    return [ordered]@{ ProxyEnable = [int]$p.ProxyEnable; ProxyServer = "$($p.ProxyServer)"; AutoConfigURL = "$($p.AutoConfigURL)" }
}
function Set-ConfigProxy($c) {
    Set-ItemProperty -Path $ChaveProxy -Name ProxyEnable -Value ([int]$c.ProxyEnable) -ErrorAction SilentlyContinue
    if ("$($c.ProxyServer)") { Set-ItemProperty -Path $ChaveProxy -Name ProxyServer -Value "$($c.ProxyServer)" } else { Remove-ItemProperty -Path $ChaveProxy -Name ProxyServer -ErrorAction SilentlyContinue }
    if ("$($c.AutoConfigURL)") { Set-ItemProperty -Path $ChaveProxy -Name AutoConfigURL -Value "$($c.AutoConfigURL)" } else { Remove-ItemProperty -Path $ChaveProxy -Name AutoConfigURL -ErrorAction SilentlyContinue }
}
function Get-DnsManuais {
    # Só DNS colocado À MÃO (o que vem automático do roteador muda ao trocar de rede e não conta)
    $r = @{}
    foreach ($k in @(Get-ChildItem $ChaveDns -ErrorAction SilentlyContinue)) { $r[$k.PSChildName] = "$((Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).NameServer)".Trim() }
    return $r
}
function Set-DnsInterface([string]$Guid, [string]$Servidores) {
    $ad = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { "$($_.InterfaceGuid)" -eq $Guid } | Select-Object -First 1
    if (-not $ad) { Set-ItemProperty -Path "$ChaveDns\$Guid" -Name NameServer -Value $Servidores; return }
    if ($Servidores) { Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses @($Servidores -split '[,\s]+' | Where-Object { $_ }) -ErrorAction Stop }
    else { Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ResetServerAddresses -ErrorAction Stop }
    Clear-DnsClientCache -ErrorAction SilentlyContinue
}
function Get-LinhasHosts([string]$Texto) {
    @($Texto -split "`r?`n" | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ } | ForEach-Object { $_ -replace '\s+', ' ' })
}
function Get-RegrasEntrada {
    @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.Group -ne $GrupoFirewall } | ForEach-Object Name)
}
function Get-EstadoConfig([switch]$ComFirewall) {
    $hostsTxt = ''; try { $hostsTxt = [IO.File]::ReadAllText($ArqHosts) } catch { }
    $e = [ordered]@{ proxy = (Get-ConfigProxy); hosts = (Get-LinhasHosts $hostsTxt); rdp = [int](Get-ItemProperty -Path $ChaveRdp -ErrorAction SilentlyContinue).fDenyTSConnections; dns = (Get-DnsManuais) }
    if ($ComFirewall) { $e.firewall = Get-RegrasEntrada }
    return $e
}
function Update-BaseConfig {
    # Grava o estado atual como "normal" (depois de você aceitar ou de o WebGuardian desfazer uma mudança)
    $b = Get-EstadoConfig
    $velha = $null; if (Test-Path $ArqBaseConfig) { try { $velha = Get-Content $ArqBaseConfig -Raw | ConvertFrom-Json } catch { } }
    $b.firewall = if ($velha -and $velha.firewall) { @($velha.firewall) } else { Get-RegrasEntrada }
    ConvertTo-Json -InputObject $b -Depth 5 | Set-Content $ArqBaseConfig -Encoding UTF8
}
function Save-CopiaConfig([string]$Nome, [string]$Texto) {
    New-Item -ItemType Directory -Force -Path $PastaCopiasConfig | Out-Null
    $f = Join-Path $PastaCopiasConfig ("{0}_{1}.txt" -f (Get-Date -Format 'yyyyMMdd_HHmmss'), $Nome)
    [IO.File]::WriteAllText($f, $Texto); return $f
}
$script:ProxFirewall = [datetime]::MinValue
function Test-Configuracoes {
    if (-not (Test-Path $ArqBaseConfig)) { Update-BaseConfig; Write-Log 'INFO' 'Configuracoes de rede guardadas como referencia (proxy, hosts, DNS, acesso remoto, firewall)'; return }
    $b = Get-Content $ArqBaseConfig -Raw | ConvertFrom-Json
    $mudou = $false
    # 1) Proxy: desvia tudo o que você acessa
    $p = Get-ConfigProxy
    $pb = [ordered]@{ ProxyEnable = [int]$b.proxy.ProxyEnable; ProxyServer = "$($b.proxy.ProxyServer)"; AutoConfigURL = "$($b.proxy.AutoConfigURL)" }
    if (($p | ConvertTo-Json -Compress) -ne ($pb | ConvertTo-Json -Compress)) {
        $abriu = ($p.ProxyEnable -eq 1 -and ($p.ProxyServer -ne $pb.ProxyServer -or $pb.ProxyEnable -ne 1)) -or ($p.AutoConfigURL -and $p.AutoConfigURL -ne $pb.AutoConfigURL)
        if ($abriu -and -not $SomenteAlertar) {
            Set-ConfigProxy $pb
            $txt = if ($p.AutoConfigURL) { "script de proxy $($p.AutoConfigURL)" } else { "proxy $($p.ProxyServer)" }
            Add-Quarentena 'Proxy' $txt "Alguem configurou um proxy: todo o seu acesso a internet passaria por ele (truque comum para roubar senhas). A mudanca foi desfeita." @{ Novo = $p; Antigo = $pb }
        } elseif ($abriu) { Test-Alerta 'Proxy' "$($p.ProxyServer) $($p.AutoConfigURL)".Trim() 'Proxy configurado (modo so alertar)' }
        else { Write-Log 'INFO' 'Proxy desligado ou removido'; $mudou = $true }
    }
    # 2) Arquivo hosts: faz um site de banco abrir num endereço falso
    $hostsTxt = ''; try { $hostsTxt = [IO.File]::ReadAllText($ArqHosts) } catch { }
    $linhas = Get-LinhasHosts $hostsTxt; $novas = @($linhas | Where-Object { @($b.hosts) -notcontains $_ })
    if ($novas.Count) {
        if (-not $SomenteAlertar) {
            $copiaNova = Save-CopiaConfig 'hosts-novo' $hostsTxt
            $semNovas = (@($hostsTxt -split "`r?`n" | Where-Object { $l = (($_ -replace '#.*$', '').Trim() -replace '\s+', ' '); -not $l -or @($b.hosts) -contains $l })) -join "`r`n"
            [IO.File]::WriteAllText($ArqHosts, $semNovas)
            Add-Quarentena 'Hosts' (($novas | Select-Object -First 3) -join ' | ') "Linhas novas no arquivo hosts do Windows: podem fazer um site (ex.: banco) abrir num endereco falso. Foram retiradas." @{ Novo = $copiaNova }
        } else { Test-Alerta 'Hosts' (($novas | Select-Object -First 3) -join ' | ') 'Linhas novas no arquivo hosts' }
    } elseif ((@($linhas) -join '|') -ne (@($b.hosts) -join '|')) { $mudou = $true }
    # 3) Acesso remoto (RDP) ligado sem você saber
    $rdp = [int](Get-ItemProperty -Path $ChaveRdp -ErrorAction SilentlyContinue).fDenyTSConnections
    if ($rdp -eq 0 -and [int]$b.rdp -eq 1) {
        if (-not $SomenteAlertar) {
            Set-ItemProperty -Path $ChaveRdp -Name fDenyTSConnections -Value 1 -ErrorAction SilentlyContinue
            Add-Quarentena 'RDP' 'Area de Trabalho Remota (RDP)' 'Alguem ligou o acesso remoto a este PC. Foi desligado de novo.' @{ }
        } else { Test-Alerta 'RDP' 'Area de Trabalho Remota' 'Acesso remoto ligado' }
    } elseif ($rdp -ne [int]$b.rdp) { $mudou = $true }
    # 4) DNS colocado à mão: troca o "catálogo de endereços" da internet
    $dns = Get-DnsManuais
    foreach ($g in @($dns.Keys)) {
        $antes = "$($b.dns.$g)"; $agora = "$($dns[$g])"
        $conhecida = @($b.dns.PSObject.Properties.Name) -contains $g   # placa nova (ex.: VPN instalada agora) não conta
        if ($conhecida -and $agora -and $agora -ne $antes) {
            if (-not $SomenteAlertar) {
                try { Set-DnsInterface $g $antes } catch { }
                Add-Quarentena 'DNS' "DNS $agora" "Alguem trocou o DNS da sua conexao (servidor que traduz nomes de sites). Voltou para o anterior ($(if ($antes) { $antes } else { 'automatico' }))." @{ Interface = $g; Novo = $agora; Antigo = $antes }
            } else { Test-Alerta 'DNS' $agora 'DNS trocado a mao' }
        } elseif ($agora -ne $antes) { $mudou = $true }
    }
    # 5) Regra de firewall nova liberando entrada (a cada 10 min: a consulta é lenta)
    if ((Get-Date) -ge $script:ProxFirewall) {
        $script:ProxFirewall = (Get-Date).AddMinutes(10)
        $agoraFw = Get-RegrasEntrada
        foreach ($n in @($agoraFw | Where-Object { @($b.firewall) -notcontains $_ })) {
            $regra = Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue; if (-not $regra) { continue }
            $prog = "$((Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $regra -ErrorAction SilentlyContinue).Program)"
            if ($prog -and $prog -ne 'Any' -and (Test-Suspeito ([Environment]::ExpandEnvironmentVariables($prog))) -and -not $SomenteAlertar) {
                Disable-NetFirewallRule -Name $n -ErrorAction SilentlyContinue
                Add-Quarentena 'Firewall' "$($regra.DisplayName)" "Regra nova no firewall liberando ENTRADA para um programa sem assinatura em pasta suspeita ($prog). Foi desativada." @{ Regra = $n }
            } else { Write-Log 'INFO' "Regra de firewall nova liberando entrada: $($regra.DisplayName) ($(if ($prog) { $prog } else { 'qualquer programa' }))" }
        }
        $b.firewall = @($agoraFw); $mudou = $true
    }
    if ($mudou) { $nb = Get-EstadoConfig; $nb.firewall = @($b.firewall); ConvertTo-Json -InputObject $nb -Depth 5 | Set-Content $ArqBaseConfig -Encoding UTF8 }
}

# ===================== EXTENSÕES DE NAVEGADOR NOVAS =====================
$ArqBaseExtensoes = Join-Path $Pasta 'extensoes_base.json'
$script:ProxExtensoes = (Get-Date).AddMinutes(3)
function Get-NomeExtensao([string]$Dir) {
    # manifest.json da versão mais nova; nomes "__MSG_x__" vêm de _locales
    $v = Get-ChildItem -LiteralPath $Dir -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $v) { return '' }
    try { $m = Get-Content -LiteralPath (Join-Path $v.FullName 'manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return '' }
    $n = "$($m.name)"
    if ($n -match '^__MSG_(.+)__$') {
        $chave = $Matches[1]
        foreach ($loc in 'pt_BR', 'pt', "$($m.default_locale)", 'en', 'en_US') {
            $f = Join-Path $v.FullName "_locales\$loc\messages.json"
            if ($loc -and (Test-Path -LiteralPath $f)) {
                try { $msgs = Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
                      $p = $msgs.PSObject.Properties | Where-Object { $_.Name -ieq $chave } | Select-Object -First 1
                      if ($p) { return "$($p.Value.message)" } } catch { }
            }
        }
    }
    return $n
}
function Get-Extensoes {
    $raizes = @(
        @{ Nav = 'Edge';  Dir = "$env:LOCALAPPDATA\Microsoft\Edge\User Data" }, @{ Nav = 'Chrome'; Dir = "$env:LOCALAPPDATA\Google\Chrome\User Data" },
        @{ Nav = 'Brave'; Dir = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" }, @{ Nav = 'Opera'; Dir = "$env:APPDATA\Opera Software\Opera Stable" },
        @{ Nav = 'Opera GX'; Dir = "$env:APPDATA\Opera Software\Opera GX Stable" })
    $lista = @{}
    foreach ($r in $raizes) {
        if (-not (Test-Path -LiteralPath $r.Dir)) { continue }
        $pastas = @(Get-Item -LiteralPath (Join-Path $r.Dir 'Extensions') -ErrorAction SilentlyContinue) +
                  @(Get-ChildItem -LiteralPath $r.Dir -Directory -ErrorAction SilentlyContinue | ForEach-Object { Get-Item -LiteralPath (Join-Path $_.FullName 'Extensions') -ErrorAction SilentlyContinue })
        foreach ($pe in @($pastas | Where-Object { $_ })) {
            foreach ($x in @(Get-ChildItem -LiteralPath $pe.FullName -Directory -ErrorAction SilentlyContinue)) {
                if ($x.Name -eq 'Temp') { continue }
                $lista["$($r.Nav)|$($x.Name)"] = @{ Nav = $r.Nav; Id = $x.Name; Dir = $x.FullName }
            }
        }
    }
    foreach ($p in @(Get-ChildItem "$env:APPDATA\Mozilla\Firefox\Profiles\*\extensions" -Filter '*.xpi' -ErrorAction SilentlyContinue)) {
        $lista["Firefox|$($p.BaseName)"] = @{ Nav = 'Firefox'; Id = $p.BaseName; Dir = $null }
    }
    return $lista
}
function Test-Extensoes {
    if ((Get-Date) -lt $script:ProxExtensoes) { return }
    $script:ProxExtensoes = (Get-Date).AddMinutes(10)
    $atual = Get-Extensoes
    if (-not (Test-Path $ArqBaseExtensoes)) { ConvertTo-Json -InputObject @($atual.Keys) | Set-Content $ArqBaseExtensoes -Encoding UTF8; return }
    $lido = Get-Content $ArqBaseExtensoes -Raw -Encoding UTF8 | ConvertFrom-Json; $base = @($lido)   # ver nota em Get-Quarentena
    foreach ($k in @($atual.Keys | Where-Object { $base -notcontains $_ })) {
        $e = $atual[$k]; $nome = ''; if ($e.Dir) { $nome = Get-NomeExtensao $e.Dir }; if (-not $nome) { $nome = $e.Id }
        Test-Alerta 'Extensao nova' "$nome ($($e.Nav))" "Uma extensao nova apareceu no $($e.Nav). Se nao foi voce que instalou, remova pelo menu de extensoes do navegador: extensoes podem ler tudo o que voce digita nos sites."
    }
    ConvertTo-Json -InputObject @($atual.Keys) | Set-Content $ArqBaseExtensoes -Encoding UTF8
}

# ===================== PENDRIVE, TECLADO E OUTROS DISPOSITIVOS USB =====================
$ArqBaseDispositivos = Join-Path $Pasta 'dispositivos_base.json'
$script:BaseDispositivos = $null
function Get-DispositivosVigiados {
    @(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='DiskDrive' OR PNPClass='Keyboard' OR PNPClass='WPD' OR PNPClass='Net'" -ErrorAction SilentlyContinue |
      Where-Object { $_.PNPClass -ne 'Net' -or "$($_.PNPDeviceID)" -like 'USB*' } |
      Where-Object { $_.PNPClass -ne 'DiskDrive' -or "$($_.PNPDeviceID)" -match '^(USBSTOR|USB|SCSI\\DISK&VEN_.*USB|SD)' } |
      ForEach-Object { [pscustomobject]@{ Id = "$($_.PNPDeviceID)"; Nome = "$($_.Name)"; Classe = "$($_.PNPClass)"; Fabricante = "$($_.Manufacturer)" } })
}
$VidsConhecidos = @{ '413C' = 'Dell'; '046D' = 'Logitech'; '045E' = 'Microsoft'; '1532' = 'Razer'; '1B1C' = 'Corsair'; '03F0' = 'HP'; '17EF' = 'Lenovo'; '04F2' = 'Chicony'; '258A' = 'Redragon'; '0951' = 'Kingston'; '0781' = 'SanDisk'; '04E8' = 'Samsung'; '05AC' = 'Apple' }
function Get-ChaveModeloUsb([string]$Id) {
    # Bug B2: o PNPDeviceID muda quando o mesmo aparelho vai para outra porta USB. O modelo (VID/PID) não muda.
    if ($Id -match '(?i)VID_([0-9A-F]{4})&PID_([0-9A-F]{4})') { return ('VID_{0}&PID_{1}' -f $Matches[1].ToUpper(), $Matches[2].ToUpper()) }
    if ($Id -match '(?i)^USBSTOR\\([^\\]+)\\([^\\&]+)') { return ('USBSTOR:{0}\{1}' -f $Matches[1].ToUpper(), $Matches[2].ToUpper()) }
    return "$Id".ToUpper()
}
function Get-FabricanteUsb($D) {
    if ("$($D.Id)" -match '(?i)VID_([0-9A-F]{4})' -and $VidsConhecidos.ContainsKey($Matches[1].ToUpper())) { return $VidsConhecidos[$Matches[1].ToUpper()] }
    $f = "$($D.Fabricante)".Trim()
    if ($f -and $f -notmatch '^\(|^(Microsoft|Padr|Standard|Gen[eé]ric)') { return $f }
    return ''
}
function Test-Dispositivos {
    $atuais = Get-DispositivosVigiados
    if ($null -eq $script:BaseDispositivos) {
        $script:BaseDispositivos = @{}
        # A base guarda o ID completo de cada aparelho e, desde a 2.1, também o modelo ("VID_413C&PID_2003").
        # Bases antigas (só IDs) ganham os modelos ao carregar, sem perder nada.
        if (Test-Path $ArqBaseDispositivos) { $lido = Get-Content $ArqBaseDispositivos -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($i in @($lido)) { if ("$i") { $script:BaseDispositivos["$i"] = $true; $script:BaseDispositivos[(Get-ChaveModeloUsb "$i")] = $true } } }
        else { foreach ($d in $atuais) { $script:BaseDispositivos[$d.Id] = $true; $script:BaseDispositivos[(Get-ChaveModeloUsb $d.Id)] = $true }; ConvertTo-Json -InputObject @($script:BaseDispositivos.Keys) | Set-Content $ArqBaseDispositivos -Encoding UTF8; return }
    }
    $novo = $false
    foreach ($d in $atuais) {
        if ($script:BaseDispositivos.ContainsKey($d.Id)) { continue }
        $modelo = Get-ChaveModeloUsb $d.Id
        $script:BaseDispositivos[$d.Id] = $true; $novo = $true
        $fab = Get-FabricanteUsb $d; $nomeFab = $d.Nome; if ($fab) { $nomeFab = "$($d.Nome) (fabricante $fab)" }
        if ($script:BaseDispositivos.ContainsKey($modelo)) {
            # Mesmo modelo já visto neste PC, ligado em outra porta: só registra
            Write-Log 'INFO' "[USB] Mesmo modelo, outra porta: $nomeFab ($modelo)"
            continue
        }
        $script:BaseDispositivos[$modelo] = $true
        switch ($d.Classe) {
            'Keyboard'  { Write-Log 'CRITICO' "[USB] Teclado novo conectado: $nomeFab"
                          Show-Alerta 'WebGuardian: teclado novo' "$nomeFab`nSe voce NAO conectou um teclado agora, desconecte o dispositivo: pode ser um pendrive que digita comandos sozinho." }
            'DiskDrive' { Test-Alerta 'USB' $d.Nome 'Pendrive ou HD externo conectado pela primeira vez. Arquivos dele sao verificados quando copiados para Downloads.' }
            'WPD'       { Test-Alerta 'USB' $d.Nome 'Celular ou dispositivo portatil conectado pela primeira vez.' }
            'Net'       { Test-Alerta 'USB' $d.Nome 'Placa de rede USB nova conectada. Se nao foi voce, desconecte.' }
        }
    }
    if ($novo) { ConvertTo-Json -InputObject @($script:BaseDispositivos.Keys) | Set-Content $ArqBaseDispositivos -Encoding UTF8 }
}

# ===================== AVISO DE VERSÃO NOVA (só avisa, nunca atualiza sozinho) =====================
# Uma consulta por dia às Releases públicas do GitHub. Não envia nenhum dado seu.
$script:VersaoNova = $null; $script:JobVersao = $null; $script:ProxVersao = (Get-Date).AddMinutes(10)
function Step-AvisoVersao {
    if ($script:JobVersao -and $script:JobVersao.State -ne 'Running') {
        $r = Receive-Job $script:JobVersao -ErrorAction SilentlyContinue; Remove-Job $script:JobVersao -Force -ErrorAction SilentlyContinue; $script:JobVersao = $null
        if ($r -and "$($r.tag_name)" -match '^v?(\d+\.\d+\.\d+)$') {
            $v = $Matches[1]
            if ([version]$v -gt [version]$VersaoGuardiao) {
                $antes = $script:VersaoNova
                $script:VersaoNova = @{ versao = $v; url = "$FonteOficial/releases/latest"; titulo = "$($r.name)" }
                if (-not $antes -or $antes.versao -ne $v) {
                    Write-Log 'INFO' "Versao nova do WebGuardian disponivel: $v (instalada: $VersaoGuardiao)"
                    Show-Alerta 'WebGuardian: versao nova' "A versao $v do WebGuardian esta disponivel no GitHub oficial."
                }
            } else { $script:VersaoNova = $null }
        }
    }
    if ((Get-Date) -ge $script:ProxVersao -and -not $script:JobVersao) {
        $script:ProxVersao = (Get-Date).AddHours(24)
        $api = ($FonteOficial -replace '^https://github\.com/', 'https://api.github.com/repos/') + '/releases/latest'
        $script:JobVersao = Start-Job -ScriptBlock { param($u) Invoke-RestMethod -Uri $u -Headers @{ 'User-Agent' = 'WebGuardian' } -TimeoutSec 20 } -ArgumentList $api
    }
}

# ===================== RELATÓRIO PARA GUARDAR OU MOSTRAR A UM TÉCNICO =====================
function Export-Relatorio([string]$Destino = '') {
    $pasta = $Destino; if (-not $pasta) { $pasta = [Environment]::GetFolderPath('Desktop') }
    $stamp = Get-Date -Format 'yyyy-MM-dd_HH-mm'
    $q = @(Get-Quarentena | Sort-Object { [int]$_.Id })
    $csv = Join-Path $pasta "WebGuardian - decisoes $stamp.csv"
    $q | ForEach-Object { [pscustomobject]@{ Numero = $_.Id; Tipo = $_.Tipo; Alvo = $_.Alvo; Motivo = $_.Motivo; Quando = $_.Quando; Situacao = $_.Estado } } |
        Export-Csv -LiteralPath $csv -NoTypeInformation -Delimiter ';' -Encoding UTF8
    $enc = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("<!doctype html><html lang=`"pt-BR`"><meta charset=`"utf-8`"><title>Relatorio WebGuardian $stamp</title>")
    [void]$sb.Append('<style>body{font:14px Segoe UI,sans-serif;margin:32px;color:#111}h1{font-size:22px}h2{font-size:16px;margin-top:28px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:5px 8px;text-align:left;vertical-align:top;font-size:12.5px}th{background:#f2f2f2}.m{font-family:Consolas,monospace}</style>')
    [void]$sb.Append("<h1>Relatorio do WebGuardian</h1><p>Computador: $(& $enc $env:COMPUTERNAME) &middot; Versao $VersaoGuardiao &middot; Gerado em $(Get-Date -Format 'dd/MM/yyyy HH:mm')<br>Para salvar em PDF: Ctrl+P &rarr; Salvar como PDF.</p>")
    [void]$sb.Append('<h2>Itens isolados e decisoes</h2><table><tr><th>#</th><th>Tipo</th><th>Alvo</th><th>Motivo</th><th>Quando</th><th>Situacao</th></tr>')
    foreach ($i in $q) { [void]$sb.Append("<tr><td>$($i.Id)</td><td>$(& $enc $i.Tipo)</td><td class=m>$(& $enc $i.Alvo)</td><td>$(& $enc $i.Motivo)</td><td>$(& $enc $i.Quando)</td><td>$(& $enc $i.Estado)</td></tr>") }
    [void]$sb.Append('</table><h2>Downloads verificados</h2><table><tr><th>Quando</th><th>Arquivo</th><th>Resultado</th><th>Detalhe</th></tr>')
    foreach ($d in @($script:DownloadsRecentes)) { [void]$sb.Append("<tr><td>$(& $enc $d.quando)</td><td class=m>$(& $enc $d.nome)</td><td>$(& $enc $d.resultado)</td><td>$(& $enc $d.detalhe)</td></tr>") }
    [void]$sb.Append('</table><h2>Atividade desta sessao (mais recente primeiro)</h2><table><tr><th>Quando</th><th>Nivel</th><th>Registro</th></tr>')
    if (Test-Path $ArqLog) { foreach ($l in @(Get-Content $ArqLog -Tail 500 -Encoding UTF8)[-1..-500]) { if ($l -match '^(\S+ \S+) \[(\w+)\] (.*)$') { [void]$sb.Append("<tr><td>$($Matches[1])</td><td>$($Matches[2])</td><td>$(& $enc $Matches[3])</td></tr>") } } }
    [void]$sb.Append('</table></html>')
    $html = Join-Path $pasta "WebGuardian - relatorio $stamp.html"
    [IO.File]::WriteAllText($html, $sb.ToString(), (New-Object Text.UTF8Encoding $true))
    Write-Log 'INFO' "Relatorio exportado para a Area de Trabalho: $html"
    return "Relatorio salvo na Area de Trabalho: 'WebGuardian - relatorio $stamp.html' (abre no navegador; Ctrl+P salva em PDF) e a planilha 'WebGuardian - decisoes $stamp.csv'."
}

# ===================== ATUALIZAÇÃO PEDIDA PELO "ATUALIZAR WEBGUARDIAN.bat" =====================
# O .bat só deixa um pedido; quem confere a assinatura é o WebGuardian JÁ INSTALADO (pasta protegida), com a
# chave oficial dele. Uma cópia adulterada da pasta baixada não consegue pular a conferência.
$ArqPedidoAtualizar = Join-Path (Join-Path $env:LOCALAPPDATA 'Guardiao') 'atualizar-pedido'
$NucleoOficial = @('WebGuardian.ps1', 'painel.html', 'INSTALAR WEBGUARDIAN.bat', 'ATUALIZAR WEBGUARDIAN.bat', 'DESINSTALAR WEBGUARDIAN.bat',
                   'VERIFICAR AUTENTICIDADE.bat', 'app\WebGuardianApp.cs', 'app\compilar.ps1', 'app\app.manifest', 'app\webguardian.ico',
                   'ferramentas\assinar-versao.ps1', 'vigia\Vigia.ps1', 'vigia\PAUSAR VIGIA.bat', 'vigia\LIMPAR BLOQUEIOS DO VIGIA.bat',
                   'ASSINATURA\manifesto.json', 'ASSINATURA\manifesto.sig', 'ASSINATURA\vigia.json', 'ASSINATURA\vigia.sig')
function Step-PedidoAtualizacao {
    if (-not (Test-Path $ArqPedidoAtualizar)) { return }
    $origem = ''; try { $origem = ([IO.File]::ReadAllText($ArqPedidoAtualizar, [Text.Encoding]::UTF8)).Trim().Trim('"').TrimEnd('\') } catch { }
    Remove-Item $ArqPedidoAtualizar -Force -ErrorAction SilentlyContinue
    if (-not $origem -or -not (Test-Path -LiteralPath (Join-Path $origem 'WebGuardian.ps1'))) { Write-Log 'ALERTA' "Pedido de atualizacao com pasta invalida: $origem"; return }
    $v = Test-Autenticidade (Join-Path $origem 'ASSINATURA') $origem
    if ($v.estado -ne 'oficial') {
        Write-Log 'ALERTA' "Atualizacao RECUSADA: a pasta $origem nao e a versao oficial ($($v.estado): $(@($v.problemas) -join '; '))"
        Show-Alerta 'WebGuardian: atualizacao recusada' "A pasta pedida nao e a versao oficial assinada. Nada foi instalado.`n$origem"
        return
    }
    if ((Confirm-AcaoSensivel 'Atualizar o WebGuardian?' "Versao instalada: $VersaoGuardiao  ->  nova: $($v.versao)`nAssinatura oficial conferida pelo WebGuardian instalado ($($v.impressao)).`nOrigem: $origem" 'pedido de atualizacao') -ne 'sim') {
        Write-Log 'INFO' "Atualizacao para $($v.versao) cancelada na confirmacao"; return
    }
    # Copia para a pasta protegida, confere DE NOVO lá (ninguém troca no meio do caminho) e só então roda
    $dest = Join-Path $Pasta 'atualizacao'
    Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($n in $NucleoOficial) { $d = Join-Path $dest $n; New-Item -ItemType Directory -Force -Path (Split-Path $d) | Out-Null; Copy-Item -LiteralPath (Join-Path $origem $n) -Destination $d -Force -ErrorAction SilentlyContinue }
    $v2 = Test-Autenticidade (Join-Path $dest 'ASSINATURA') $dest
    if ($v2.estado -ne 'oficial' -or $v2.versao -ne $v.versao) { Write-Log 'ALERTA' "Atualizacao interrompida: a copia mudou durante a transferencia ($($v2.estado))"; return }
    Write-Log 'INFO' "Atualizacao para $($v.versao) aprovada: iniciando a partir da copia conferida em $dest"
    Start-Process powershell.exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$(Join-Path $dest 'WebGuardian.ps1')`"", '-Atualizar')
}

# ===================== AGENTE DO PAINEL (local, por regras: não usa a internet) =====================
# Analisa cada item isolado (veredito, confiança, evidências, recomendação), classifica os alertas, conversa,
# gera relatórios e, se você deixar, age sozinho em emergência pelas regras ligadas. Contrato: AGENTE-API.md.
# Nada sai do PC. Liberar continua pedindo a confirmação do Windows e Apagar sempre pede a sua.
$ArqAgente = Join-Path $Pasta 'agente.json'
$script:Agente = $null
$script:FilaAgente = New-Object System.Collections.ArrayList     # alertas escritos por Write-Log, para o agente
$script:AgenteMudou = $false
$script:ProxAgenteConexoes = [datetime]::MinValue
$script:ProxAgenteDispositivos = [datetime]::MinValue
$script:ConexoesVistasAgente = @{}
$ModosAgente = @('sugere', 'emergencia', 'automatico')
$RegrasAgente = [ordered]@{
    rede     = @{ nome = 'Desconectar da internet em invasão confirmada'; descricao = 'Logon remoto bem-sucedido vindo de um endereço da internet. O agente desliga Wi-Fi e cabo; você reconecta pelo painel.' }
    congelar = @{ nome = 'Congelar programa sem assinatura enviando dados'; descricao = 'Programa sem assinatura digital, fora das pastas que o WebGuardian já vigia (ex.: Área de Trabalho, Documentos), conectado à internet, com confiança acima de 90%.' }
    ip       = @{ nome = 'Bloquear IP com tentativas de senha em massa'; descricao = 'Mais de 10 senhas erradas do mesmo endereço em 10 minutos quando o WebGuardian está no modo só alertar (no modo normal ele mesmo já bloqueia com 5).' }
}
$TiposAgente = @{ IP = 'Endereço bloqueado'; Processo = 'Programa suspeito'; Usuario = 'Usuário novo'; Administrador = 'Administrador novo'
                  Servico = 'Serviço novo'; Tarefa = 'Tarefa agendada nova'; Inicializacao = 'Inicialização automática'; Arquivo = 'Download suspeito'
                  Ameaca = 'Ameaça do antivírus'; Proxy = 'Proxy configurado'; Hosts = 'Arquivo hosts alterado'; DNS = 'DNS trocado'
                  RDP = 'Acesso remoto ligado'; Firewall = 'Regra de firewall nova' }

function Add-PropAgente($Obj, [string]$Nome, $Valor) { if ($Obj.PSObject.Properties.Name -notcontains $Nome) { $Obj | Add-Member -NotePropertyName $Nome -NotePropertyValue $Valor } }
function Get-Agente {
    if ($script:Agente) { return $script:Agente }
    $a = $null
    if (Test-Path $ArqAgente) { try { $a = Get-Content $ArqAgente -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $a = $null } }
    if (-not $a) { $a = [pscustomobject]@{} }
    Add-PropAgente $a 'modo' 'emergencia'; Add-PropAgente $a 'pausado' $false; Add-PropAgente $a 'prox' 1; Add-PropAgente $a 'ultimaAnalise' ''
    Add-PropAgente $a 'regras' ([pscustomobject]@{}); foreach ($k in $RegrasAgente.Keys) { Add-PropAgente $a.regras $k $true }
    foreach ($k in 'analises', 'acoes', 'relatorios', 'alertas') { Add-PropAgente $a $k @(); $a.$k = @($a.$k | Where-Object { $_ }) }
    Add-PropAgente $a 'vistos' ([pscustomobject]@{}); Add-PropAgente $a 'semeado' $false
    if ($ModosAgente -notcontains "$($a.modo)") { $a.modo = 'emergencia' }
    $script:Agente = $a
    return $a
}
function Save-Agente {
    $a = Get-Agente
    $a.analises = @($a.analises | Select-Object -Last 100); $a.acoes = @($a.acoes | Select-Object -Last 100)
    $a.relatorios = @($a.relatorios | Select-Object -Last 14); $a.alertas = @($a.alertas | Select-Object -Last 200)
    ConvertTo-Json -InputObject $a -Depth 8 | Set-Content $ArqAgente -Encoding UTF8
    $script:AgenteMudou = $false
}
function New-IdAgente([string]$Prefixo) { $a = Get-Agente; $n = [int]$a.prox; $a.prox = $n + 1; return "$Prefixo$n" }
function Write-LogAgente([string]$Nivel, [string]$Msg) { Write-Log $Nivel "[Agente] $Msg" }   # "[Agente]" não volta para a fila
function Remove-Acentos([string]$Texto) {
    $n = "$Texto".Normalize([Text.NormalizationForm]::FormD); $sb = New-Object Text.StringBuilder
    foreach ($c in $n.ToCharArray()) { if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($c) -ne 'NonSpacingMark') { [void]$sb.Append($c) } }
    return $sb.ToString()
}
function Test-AgenteAge { $a = Get-Agente; return (-not $a.pausado -and $a.modo -ne 'sugere') }

# ---------- Dispositivos já vistos (para reconhecer o "mesmo teclado em outra porta", bug B2) ----------
function Get-ChaveModelo([string]$Id) { return Get-ChaveModeloUsb $Id }
function Update-VistosAgente {
    $a = Get-Agente; $agora = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    if (-not $a.semeado) {
        if (Test-Path $ArqBaseDispositivos) { try { $b = Get-Content $ArqBaseDispositivos -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($id in @($b)) { if ($id) { Add-PropAgente $a.vistos "*|$(Get-ChaveModelo "$id")" $agora } } } catch { } }
        $a.semeado = $true; $script:AgenteMudou = $true
    }
    foreach ($d in @(Get-DispositivosVigiados)) {
        $k = "$($d.Classe)|$(Get-ChaveModelo $d.Id)"
        if ($a.vistos.PSObject.Properties.Name -notcontains $k) { Add-PropAgente $a.vistos $k $agora; $script:AgenteMudou = $true }
    }
}
function Find-VistoAgente([string]$Classe, [string]$Nome, [datetime]$Quando) {
    $a = Get-Agente
    foreach ($d in @(Get-DispositivosVigiados | Where-Object { $_.Classe -eq $Classe -and $_.Nome -eq $Nome })) {
        $m = Get-ChaveModelo $d.Id
        foreach ($k in @("$Classe|$m", "*|$m")) {
            $v = $a.vistos.$k; if (-not $v) { continue }
            try { $dt = [datetime]::ParseExact("$v", 'yyyy-MM-dd HH:mm:ss', $null) } catch { continue }
            if ($dt -lt $Quando.AddMinutes(-2)) { return [pscustomobject]@{ desde = $dt; modelo = $m } }
        }
    }
    return $null
}
function Resolve-CaminhoDriver([string]$ImagePath) {
    # Para avisos antigos (antes da 2.1) com os formatos de driver do evento 7045: \SystemRoot\..., System32\..., \??\C:\...
    $p = "$ImagePath".Trim().Trim('"')
    $mm = [regex]::Match($p, '(?i)^(.+?\.(exe|sys|dll))(\s|$)'); if ($mm.Success) { $p = $mm.Groups[1].Value }
    $p = [Environment]::ExpandEnvironmentVariables($p)
    if ($p.StartsWith('\??\')) { $p = $p.Substring(4) }
    if ($p -match '(?i)^\\SystemRoot\\') { $p = Join-Path $env:SystemRoot $p.Substring(12) }
    elseif ($p -match '(?i)^(System32|SysWOW64)\\') { $p = Join-Path $env:SystemRoot $p }
    return $p
}

# ---------- Classificação de um alerta (para a conversa, os relatórios e as regras) ----------
function Get-ClassificacaoAlerta([string]$Nivel, [string]$Msg, [datetime]$Quando) {
    # Devolve @{ titulo; veredito (ameaca | suspeito | falso-positivo | info); explicacao }
    $r = { param($t, $v, $e) @{ titulo = $t; veredito = $v; explicacao = $e } }
    if ($Msg -match '^\[USB\] Teclado novo conectado: (.+?)(?: \(fabricante [^)]+\))?$') {
        $v = Find-VistoAgente 'Keyboard' $Matches[1].Trim() $Quando
        if ($v) { return & $r 'Teclado conhecido em outra porta' 'falso-positivo' "Esse modelo ($($v.modelo)) já estava neste PC desde $($v.desde.ToString('dd/MM/yyyy')); ele só foi ligado em outra porta USB (bug B2)." }
        return & $r 'Teclado novo' 'suspeito' 'Um teclado que este PC nunca viu foi ligado. Se não foi você, desconecte: pode ser um pendrive que digita comandos sozinho.'
    }
    if ($Msg -match '^\[USB\] (.+?) - (Pendrive|Celular|Placa de rede)') {
        $classe = switch ($Matches[2]) { 'Pendrive' { 'DiskDrive' } 'Celular' { 'WPD' } default { 'Net' } }
        $nome = $Matches[1].Trim()
        if (Find-VistoAgente $classe $nome $Quando) { return & $r "$($Matches[2]) conhecido em outra porta" 'falso-positivo' "'$nome' já tinha sido ligado neste PC antes; só mudou a porta USB." }
        return & $r "$($Matches[2]) novo" 'suspeito' "'$nome' foi ligado pela primeira vez. Se foi você, está tudo bem."
    }
    if ($Msg -match '^\[Servico novo\] (\S+) - o arquivo indicado nao existe: (.+)$') {
        $cam = Resolve-CaminhoDriver $Matches[2]
        if ((Test-Path -LiteralPath $cam) -and (Get-Editor $cam) -eq 'microsoft') { return & $r "Driver do Windows ($($Matches[1]))" 'falso-positivo' "O arquivo existe ($cam) e é assinado pela Microsoft. O WebGuardian não entendeu o formato do caminho (bug B3)." }
        return & $r "Serviço novo ($($Matches[1]))" 'suspeito' "O serviço aponta para um arquivo que não existe: $($Matches[2])."
    }
    if ($Msg -match 'base de ameacas .*desatualizada|base do Defender falhou|atualizar a base do Defender') { return & $r 'Base do antivírus sem atualizar' 'info' 'Normal se o PC estava sem internet. Se continuar por mais de um dia, atualize o antivírus.' }
    if ($Msg -match '(?i)AMEACA|encontrou \d+ ameaca|Ameaca no sistema') { return & $r 'Ameaça encontrada pelo antivírus' 'ameaca' 'O antivírus encontrou uma ameaça. Não abra o arquivo; veja a aba Decisões.' }
    if ($Msg -match 'Defender esta DESLIGADA|NENHUM antivirus') { return & $r 'Antivírus desligado' 'ameaca' 'O PC está sem proteção em tempo real. Religue em Segurança do Windows.' }
    if ($Msg -match 'Log de seguranca foi APAGADO') { return & $r 'Log de segurança apagado' 'ameaca' 'Apagar o registro de segurança é um sinal clássico de invasor escondendo rastros.' }
    if ($Msg -match 'ALTERADOS depois de instalados|NAO e a versao oficial') { return & $r 'WebGuardian alterado' 'ameaca' 'Os arquivos instalados não conferem com a assinatura oficial. Reinstale a versão oficial.' }
    if ($Msg -match 'BEM-SUCEDIDO') { return & $r 'Logon remoto vindo da internet' 'ameaca' 'Alguém entrou no PC pela rede vindo de fora. Troque a senha dessa conta usando outro aparelho.' }
    if ($Msg -match 'NAO confirmada na janela do Windows') { return & $r 'Ação do painel não confirmada' 'suspeito' 'Normal se você cancelou. Várias seguidas sem você ter clicado podem ser um programa tentando liberar itens sozinho.' }
    if ($Msg -match '^\[Entrada\] Senha errada') { return & $r 'Senha errada na entrada do Windows' 'suspeito' 'Se não foi você, alguém tentou entrar no PC.' }
    if ($Msg -match '^\[Entrada\] Tentativa de entrada recusada') { return & $r 'Entrada recusada (PIN, digital ou rosto)' 'info' 'Um ou dois de vez em quando é normal.' }
    if ($Msg -match '^\[Extensao nova\] (.+) \(([^)]+)\)') { return & $r "Extensão nova no $($Matches[2])" 'suspeito' "'$($Matches[1])': se não foi você que instalou, remova. Extensões podem ler o que você digita." }
    if ($Msg -match '^\[Download\] (.+?) - programa SEM assinatura') { return & $r 'Programa sem assinatura baixado' 'suspeito' "'$($Matches[1])' não tem assinatura digital: só abra se confiar na origem." }
    if ($Msg -match '^\[Download\] (.+?) - (confianca de \d+%.*?) \| programa #') { return & $r 'Arquivo com pouca confiança no programa' 'suspeito' "'$($Matches[1])': $($Matches[2])." }
    if ($Msg -match '^\[Download\]') { return & $r 'Download com alerta' 'suspeito' 'O WebGuardian desconfiou do arquivo baixado.' }
    if ($Msg -match '^\[(Servico novo|Tarefa nova|Inicializacao nova)\] (.+?) - ') { return & $r "$($Matches[1] -replace 'Servico', 'Serviço' -replace 'Inicializacao', 'Inicialização'): $($Matches[2])" 'suspeito' 'Algo novo passou a rodar sozinho no Windows. Se você instalou um programa agora, é provável que seja dele.' }
    if ($Msg -match '^#(\d+) \[(\w+)\] ') { $tp = $TiposAgente[$Matches[2]]; if (-not $tp) { $tp = $Matches[2] }; return & $r "$tp isolado (#$($Matches[1]))" 'suspeito' 'O WebGuardian isolou o item; a análise dele está na aba Decisões.' }
    return & $r 'Alerta do WebGuardian' 'suspeito' $Msg
}

# ---------- Análise de um item isolado (o que aparece dentro do item em Decisões) ----------
function Get-AnaliseItem($Item) {
    $tipo = "$($Item.Tipo)"; $alvo = "$($Item.Alvo)"; $mot = "$($Item.Motivo)"; $d = $Item.Desfazer
    $ev = New-Object System.Collections.Generic.List[string]
    $ev.Add("Motivo do WebGuardian: $mot")
    $v = 'suspeito'; $c = 60; $rec = 'manter'; $res = 'O WebGuardian isolou este item por precaução. Mantenha isolado até ter certeza.'
    switch ($tipo) {
        'Arquivo' {
            if ($mot -match '(?i)extensao falsa|invisivel|espacos|protetor de tela|painel de controle|\.scr|\.pif|\.cpl') { $v = 'ameaca'; $c = 96; $rec = 'apagar'; $res = 'O nome do arquivo esconde que ele é um programa. É um truque típico de golpe: nenhum arquivo legítimo precisa disso.' }
            elseif ($mot -match '(?i)ameaca|antivirus|defender') { $v = 'ameaca'; $c = 95; $rec = 'apagar'; $res = 'O antivírus apontou o arquivo como ameaça.' }
            else { $v = 'suspeito'; $c = 70; $rec = 'manter'; $res = 'O arquivo baixado tem um formato usado em golpes. Mantenha isolado se você não esperava recebê-lo.' }
        }
        'Ameaca' { $v = 'ameaca'; $c = 97; $rec = 'apagar'; $res = 'O antivírus identificou esta ameaça. Liberar só faz sentido se você tiver certeza de que é alarme falso.' }
        'Processo' {
            $cam = "$($d.Caminho)"; $ed = ''; if ($cam) { try { $ed = Get-Editor $cam } catch { } }
            if ($cam) { $ev.Add("Programa: $cam") }
            if ($ed -eq 'sem-assinatura') { $ev.Add('Sem assinatura digital') } elseif ($ed -like 'assinado:*') { $ev.Add("Assinado por $($ed.Substring(9))") } elseif ($ed -eq 'microsoft') { $ev.Add('Assinado pela Microsoft') }
            if ($mot -match '(?:conectado|tentando conectar) a (\S+)') { $ev.Add("Conexão com $($Matches[1])") }
            if ($mot -match 'porta (\d+) aberta') { $ev.Add("Porta $($Matches[1]) aberta esperando conexões de fora") }
            if ($ed -like 'assinado:*' -or $ed -eq 'microsoft') { $v = 'falso-positivo'; $c = 80; $rec = 'liberar'; $res = 'O programa tem assinatura digital válida de uma empresa conhecida. Provavelmente é um programa legítimo.' }
            elseif ($mot -match 'porta \d+ aberta') { $v = 'ameaca'; $c = 92; $rec = 'apagar'; $res = 'Um programa sem assinatura deixou uma porta aberta esperando conexões da internet: é o comportamento de uma porta dos fundos.' }
            elseif ($cam -match '(?i)\\(AppData\\Local\\Temp|Windows\\Temp|\$Recycle\.Bin|Users\\Public)\\') { $v = 'ameaca'; $c = 92; $rec = 'apagar'; $res = 'Um programa sem assinatura rodando de uma pasta temporária e falando com a internet é o padrão de ladrões de senha e programas espiões.' }
            elseif ($cam -match '(?i)\\Downloads\\') { $v = 'suspeito'; $c = 75; $rec = 'manter'; $res = 'É um programa baixado, sem assinatura, que tentou usar a internet. Se você o abriu de propósito e confia no site, pode liberar; senão, apague.' }
            else { $v = 'suspeito'; $c = 78; $rec = 'manter'; $res = 'Programa sem assinatura em pasta de dados de programas, usando a internet. Pode ser um atualizador legítimo; mantenha isolado se não reconhecer o nome.' }
        }
        'IP' {
            $ev.Add("Endereço: $alvo")
            if ($mot -match 'BEM-SUCEDIDO') { $v = 'ameaca'; $c = 97; $rec = 'manter'; $res = 'Alguém conseguiu entrar no PC pela rede vindo da internet. Mantenha o bloqueio e troque a senha dessa conta usando outro aparelho.' }
            elseif ($mot -match 'senhas erradas') { $v = 'ameaca'; $c = 90; $rec = 'manter'; $res = 'Muitas senhas erradas seguidas do mesmo endereço: é alguém tentando adivinhar a senha (força bruta). Mantenha bloqueado.' }
            else { $v = 'suspeito'; $c = 70; $rec = 'manter' }
        }
        'Usuario' { $v = 'suspeito'; $c = 75; $rec = 'manter'; $res = "Uma conta nova ('$alvo') foi criada no Windows e o WebGuardian a desativou. Se não foi você que criou, apague." }
        'Administrador' { $v = 'suspeito'; $c = 80; $rec = 'manter'; $res = "A conta '$alvo' foi colocada entre os Administradores e o WebGuardian a tirou de lá. Se não foi você, mantenha assim." }
        { $_ -in 'Servico', 'Tarefa', 'Inicializacao' } {
            $exe = "$($d.Exe)"; if (-not $exe -and $d.Valor) { $exe = Get-ExeDeComando "$($d.Valor)" }
            $ed = ''; if ($exe) { $ev.Add("Programa: $exe"); try { $ed = Get-Editor $exe } catch { } }
            if ($ed -eq 'sem-assinatura') { $ev.Add('Sem assinatura digital') } elseif ($ed -like 'assinado:*') { $ev.Add("Assinado por $($ed.Substring(9))") }
            if ($mot -match 'padrao de ataque') { $v = 'ameaca'; $c = 95; $rec = 'apagar'; $res = 'O comando tem cara de ataque: baixa algo da internet ou esconde código. Programas legítimos não se instalam assim.' }
            elseif ($mot -match 'endereco remoto') { $v = 'ameaca'; $c = 88; $rec = 'apagar'; $res = 'Uma ferramenta do Windows foi configurada para buscar algo na internet sozinha, um truque comum de invasores.' }
            elseif ($ed -like 'assinado:*' -or $ed -eq 'microsoft') { $v = 'falso-positivo'; $c = 75; $rec = 'liberar'; $res = 'O programa tem assinatura digital válida. Se você instalou ou atualizou algo agora, pode liberar.' }
            elseif ($mot -match 'sem assinatura em pasta suspeita') { $v = 'ameaca'; $c = 85; $rec = 'apagar'; $res = 'Um programa sem assinatura, numa pasta usada por golpes, tentou iniciar sozinho com o Windows.' }
            else { $v = 'suspeito'; $c = 65; $rec = 'manter'; $res = 'Algo novo tentou rodar sozinho no Windows. Se você não instalou nada agora, mantenha isolado.' }
        }
        { $_ -in 'Proxy', 'Hosts' } { $v = 'ameaca'; $c = 85; $rec = 'apagar'; $res = 'Essa mudança desviaria o seu acesso a sites (por exemplo, o do banco) e é um truque comum para roubar senhas. O WebGuardian já desfez; Apagar mantém desfeito.' }
        'DNS' {
            if ($alvo -match '\b(1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9|149\.112\.112\.112|208\.67\.22[02]\.22[02])\b') { $v = 'falso-positivo'; $c = 70; $rec = 'liberar'; $res = 'O DNS novo é de um serviço público conhecido (Cloudflare, Google, Quad9 ou OpenDNS). Se foi você que trocou, pode liberar.' }
            else { $v = 'suspeito'; $c = 80; $rec = 'apagar'; $res = 'O DNS foi trocado para um servidor desconhecido, o que pode levar você a sites falsos. Apagar mantém o DNS anterior.' }
        }
        'RDP' { $v = 'suspeito'; $c = 80; $rec = 'apagar'; $res = 'Alguém ligou o acesso remoto a este PC. Se você não usa Área de Trabalho Remota, Apagar mantém desligado.' }
        'Firewall' { $v = 'ameaca'; $c = 88; $rec = 'apagar'; $res = 'Uma regra nova abria o PC para conexões vindas de fora para um programa sem assinatura.' }
    }
    $ev.Add("Isolado em $($Item.Quando)")
    $tit = $TiposAgente[$tipo]; if (-not $tit) { $tit = $tipo }
    return [pscustomobject]@{ veredito = $v; confianca = $c; recomendacao = $rec; resumo = $res; evidencias = @($ev); titulo = $tit }
}

function Add-AnaliseItem($Item) {
    $a = Get-Agente; $r = Get-AnaliseItem $Item
    $an = [pscustomobject]@{ id = (New-IdAgente 'a'); itemId = "$($Item.Id)"; tipo = "$($Item.Tipo)"; titulo = $r.titulo; alvo = "$($Item.Alvo)"
                             quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); itemQuando = "$($Item.Quando)"; veredito = $r.veredito; confianca = $r.confianca
                             recomendacao = $r.recomendacao; estado = 'pendente'; resumo = $r.resumo; evidencias = @($r.evidencias); decisao = '' }
    $a.analises = @($a.analises) + $an; $a.ultimaAnalise = $an.quando; $script:AgenteMudou = $true
    return $an
}

# ---------- Regras de emergência ----------
function Add-AcaoAgente([string]$Tipo, [string]$Acao, [string]$Alvo, [string]$Motivo, [string]$ItemId = '', [bool]$Reversivel = $true) {
    $a = Get-Agente
    $x = [pscustomobject]@{ id = (New-IdAgente 'x'); tipo = $Tipo; quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); acao = $Acao; alvo = $Alvo; motivo = $Motivo
                            estado = 'ativa'; reversivel = $Reversivel; itemId = $ItemId }
    $a.acoes = @($a.acoes) + $x; $script:AgenteMudou = $true
    Write-LogAgente 'CRITICO' "$Acao ($Alvo): $Motivo. Para desfazer: aba Agente IA > Acoes automaticas."
    Show-Alerta 'WebGuardian: o agente agiu' "$Acao`n$Motivo"
    return $x
}
function Invoke-RegraRede([string]$Motivo) {
    if (-not (Test-AgenteAge) -or -not (Get-Agente).regras.rede) { return }
    if (Test-Path $ArqRede) { return }   # já desconectado
    $r = Invoke-IsolarRede
    if ($r -match '^Nenhuma') { return }
    [void](Add-AcaoAgente 'rede' 'Desconectou o PC da internet' 'Wi-Fi e cabo' $Motivo)
}
function Invoke-RegraIp([string]$Ip, [int]$Falhas) {
    if (-not (Test-AgenteAge) -or -not (Get-Agente).regras.ip) { return }
    $nome = "Guardiao - IP $Ip"
    if (Get-NetFirewallRule -DisplayName "$nome*" -ErrorAction SilentlyContinue) { return }
    New-NetFirewallRule -DisplayName "$nome (entrada)" -Group $GrupoFirewall -Direction Inbound -RemoteAddress $Ip -Action Block | Out-Null
    New-NetFirewallRule -DisplayName "$nome (saida)" -Group $GrupoFirewall -Direction Outbound -RemoteAddress $Ip -Action Block | Out-Null
    $motivo = "$Falhas senhas erradas em 10 min (bloqueado pelo agente)"
    Add-Quarentena 'IP' $Ip $motivo @{ Regra = $nome }
    $item = @(Get-Quarentena | Where-Object { $_.Tipo -eq 'IP' -and $_.Alvo -eq $Ip -and $_.Estado -eq 'ISOLADO' }) | Select-Object -Last 1
    [void](Add-AcaoAgente 'ip' 'Bloqueou o endereço no firewall' $Ip $motivo "$($item.Id)")
}
function Get-CandidatoCongelar($Proc, $Conexao) {
    # Programa sem assinatura, rodando da pasta do usuário FORA das pastas que o WebGuardian já vigia, falando com a internet
    $cam = "$($Proc.Path)"
    if (-not $cam -or (Test-Suspeito $cam) -or (Test-Confiavel $cam)) { return $null }
    if ($cam -notlike "$env:SystemDrive\Users\*" -or $cam -match '(?i)\\AppData\\') { return $null }
    if ((Get-Editor $cam) -ne 'sem-assinatura') { return $null }
    if (Test-ProgramaAprovado $cam) { return $null }   # parte de um programa que você aprovou
    $c = 88; $ev = @('Sem assinatura digital', "Roda de $(Split-Path $cam)", "Conectado a $($Conexao.RemoteAddress):$($Conexao.RemotePort)")
    try { if ((Get-Item -LiteralPath $cam -ErrorAction Stop).CreationTime -gt (Get-Date).AddDays(-7)) { $c += 6; $ev += 'Arquivo criado nos últimos 7 dias' } } catch { }
    if (@(80, 443) -notcontains [int]$Conexao.RemotePort) { $c += 4; $ev += "Porta incomum ($($Conexao.RemotePort))" }
    return [pscustomobject]@{ caminho = $cam; confianca = [Math]::Min(98, $c); evidencias = $ev }
}
function Test-ConexoesAgente {
    $a = Get-Agente
    if ($a.pausado) { return }
    $limite = 90; if ($a.modo -eq 'automatico') { $limite = 80 }
    foreach ($cx in @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { ($_.State -eq 'Established' -or $_.State -eq 'SynSent') -and -not (Test-IpPrivado $_.RemoteAddress) })) {
        $procId = [int]$cx.OwningProcess; if ($procId -le 4 -or $procId -eq $PID) { continue }
        $p = Get-Process -Id $procId -ErrorAction SilentlyContinue; if (-not $p -or -not $p.Path) { continue }
        $ini = ''; try { $ini = $p.StartTime.Ticks } catch { }
        $chave = "$procId|$($p.Path)|$ini"
        if ($script:ConexoesVistasAgente.ContainsKey($chave)) { continue }
        $cand = Get-CandidatoCongelar $p $cx
        $script:ConexoesVistasAgente[$chave] = $true
        if (-not $cand) { continue }
        if (Test-ProcessoProtegido $procId) { continue }   # nunca congela o antivírus nem o Vigia
        if ((Test-AgenteAge) -and $a.regras.congelar -and $cand.confianca -ge $limite) {
            $ok = [Guardiao.Proc]::Suspend($procId)
            $regra = "Guardiao - Programa $([IO.Path]::GetFileName($cand.caminho)) $procId"
            New-NetFirewallRule -DisplayName $regra -Group $GrupoFirewall -Direction Outbound -Program $cand.caminho -Action Block | Out-Null
            New-NetFirewallRule -DisplayName "$regra (entrada)" -Group $GrupoFirewall -Direction Inbound -Program $cand.caminho -Action Block | Out-Null
            $motivo = "Programa sem assinatura enviando dados ($($cand.confianca)% de confianca; congelado pelo agente; suspenso: $ok)"
            Add-Quarentena 'Processo' "$($cand.caminho) (PID $procId)" $motivo @{ Pid = $procId; Caminho = $cand.caminho; Regra = $regra }
            $item = @(Get-Quarentena | Where-Object { $_.Tipo -eq 'Processo' -and $_.Estado -eq 'ISOLADO' -and "$($_.Desfazer.Pid)" -eq "$procId" }) | Select-Object -Last 1
            [void](Add-AcaoAgente 'congelar' 'Congelou o programa e cortou a internet dele' ([IO.Path]::GetFileName($cand.caminho)) "Sem assinatura enviando dados, $($cand.confianca)% de confiança" "$($item.Id)")
            Start-ScanDefender $cand.caminho
        } else {
            Write-LogAgente 'ALERTA' "Programa sem assinatura conectado a internet: $($cand.caminho) ($($cand.confianca)% de confianca). Nada foi feito (modo ou regra do agente); confira se voce reconhece."
        }
    }
}

# ---------- O ciclo do agente (chamado pelo monitor) ----------
function Step-Agente {
    $a = Get-Agente
    $fila = @($script:FilaAgente.ToArray()); $script:FilaAgente.Clear()
    $q = @(Get-Quarentena)
    # Itens decididos no painel (Liberar/Apagar): a análise sai da fila; ações ligadas a eles também
    foreach ($an in @($a.analises | Where-Object { $_.estado -eq 'pendente' })) {
        $it = $q | Where-Object { "$($_.Id)" -eq "$($an.itemId)" } | Select-Object -First 1
        if (-not $it -or $it.Estado -ne 'ISOLADO') { $an.estado = 'decidida'; $an.decisao = "$($it.Estado)".ToLower(); $script:AgenteMudou = $true }
    }
    foreach ($x in @($a.acoes | Where-Object { $_.estado -eq 'ativa' -and $_.itemId })) {
        $it = $q | Where-Object { "$($_.Id)" -eq "$($x.itemId)" } | Select-Object -First 1
        if ($it -and $it.Estado -eq 'LIBERADO') { $x.estado = 'desfeita'; $script:AgenteMudou = $true }
        elseif ($it -and $it.Estado -ne 'ISOLADO') { $x.reversivel = $false; $script:AgenteMudou = $true }
    }
    if ($x = @($a.acoes | Where-Object { $_.estado -eq 'ativa' -and $_.tipo -eq 'rede' }) | Select-Object -First 1) {
        if (-not (Test-Path $ArqRede)) { $x.estado = 'desfeita'; $script:AgenteMudou = $true }   # você reconectou pelo painel
    }
    if ((Get-Date) -ge $script:ProxAgenteDispositivos) { $script:ProxAgenteDispositivos = (Get-Date).AddSeconds(30); try { Update-VistosAgente } catch { } }
    if (-not $a.pausado) {
        foreach ($e in $fila) {
            $qd = Get-Date; try { $qd = [datetime]::ParseExact($e.quando, 'yyyy-MM-dd HH:mm:ss', $null) } catch { }
            $cl = Get-ClassificacaoAlerta $e.nivel $e.msg $qd
            $a.alertas = @($a.alertas) + [pscustomobject]@{ quando = $e.quando; nivel = $e.nivel; msg = $e.msg; titulo = $cl.titulo; veredito = $cl.veredito; explicacao = $cl.explicacao }
            $script:AgenteMudou = $true
            if ($e.msg -match 'Logon remoto \(tipo \d+\) BEM-SUCEDIDO de IP externo') { Invoke-RegraRede "Logon remoto bem-sucedido vindo da internet: $($e.msg -replace '^#\d+ ', '')" }
            if ($e.msg -match '^\[IP\] (\S+) - (\d+) senhas erradas' -and [int]$Matches[2] -ge 10) { Invoke-RegraIp $Matches[1] ([int]$Matches[2]) }
        }
        foreach ($it in @($q | Where-Object { $_.Estado -eq 'ISOLADO' })) {
            if (-not (@($a.analises) | Where-Object { "$($_.itemId)" -eq "$($it.Id)" })) { try { [void](Add-AnaliseItem $it) } catch { } }
        }
        # Automático: segue sozinho as recomendações "manter isolado" de alta confiança (Liberar e Apagar nunca são automáticos)
        if ($a.modo -eq 'automatico') {
            foreach ($an in @($a.analises | Where-Object { $_.estado -eq 'pendente' -and $_.recomendacao -eq 'manter' -and [int]$_.confianca -ge 90 })) {
                $an.estado = 'decidida'; $an.decisao = 'manter'; $script:AgenteMudou = $true
                [void](Add-AcaoAgente 'manter' 'Manteve isolado' "#$($an.itemId) $($an.alvo)" "$($an.titulo), $($an.confianca)% de confiança" $an.itemId $false)
            }
        }
        if ((Get-Date) -ge $script:ProxAgenteConexoes) { $script:ProxAgenteConexoes = (Get-Date).AddSeconds(60); try { Test-ConexoesAgente } catch { } }
        # Terminou uma verificação (pelo painel, pela conversa ou a automática): o agente confere também
        if ($script:ConferirAgente) { $c = $script:ConferirAgente; $script:ConferirAgente = $null; try { [void](Invoke-ConferenciaAgente $c) } catch { } }
        $hoje = Get-Date -Format 'yyyy-MM-dd'
        if ((Get-Date).Hour -ge 12 -and -not (@($a.relatorios) | Where-Object { $_.data -eq $hoje })) { try { [void](New-RelatorioAgente) } catch { } }
    }
    if ($script:AgenteMudou) { Save-Agente }
}

# ---------- Conferência do agente (junto com cada verificação do antivírus) ----------
function Get-SinaisInvasaoAgente {
    # Os sinais que o agente confere por conta própria, além do antivírus. Devolve @{ problemas; ok; fontes }
    $l = New-Object System.Collections.Generic.List[string]; $ok = New-Object System.Collections.Generic.List[string]; $f = @()
    $ontem = (Get-Date).AddDays(-1).ToString('yyyy-MM-dd')
    $rem = @(Get-Quarentena | Where-Object { $_.Tipo -eq 'IP' -and "$($_.Motivo)" -match 'BEM-SUCEDIDO' -and "$($_.Quando)" -ge $ontem })
    if ($rem.Count) { $l.Add("Alguém entrou pela rede vindo da internet ($(@($rem | ForEach-Object { $_.Alvo }) -join ', ')). Troque a senha do Windows usando outro aparelho."); $f += @($rem | ForEach-Object { @{ tipo = 'análise'; id = "#$($_.Id)" } }) } else { $ok.Add('ninguém entrou pela rede vindo da internet') }
    $linhas = @(@(Get-LinhasLogPeriodo 'ontem') + @(Get-LinhasLogPeriodo 'hoje'))
    $erradas = @($linhas | Where-Object { $_ -match '\[Entrada\] Senha errada' }).Count
    if ($erradas -ge 3) { $l.Add("$erradas senhas erradas na entrada do Windows desde ontem.") } else { $ok.Add('sem tentativas de senha em massa') }
    $pend = @(Get-Quarentena | Where-Object { $_.Estado -eq 'ISOLADO' })
    if ($pend.Count) { $l.Add("$($pend.Count) item(ns) isolado(s) esperando decisão: o que o WebGuardian pegou já está preso.") } else { $ok.Add('nada isolado esperando decisão') }
    $cx = @(); try { $cx = Get-Cacheado 'conexoes' 8 { Get-ConexoesExternas }; $cx = @($cx | Where-Object { $_ -and $_.pid -and $_.suspeito }) } catch { }
    if ($cx.Count) { $l.Add("Programa(s) suspeito(s) conectado(s) agora: $(@($cx | ForEach-Object { $_.nome }) -join ', ').") } else { $ok.Add('nenhum programa suspeito conectado') }
    $remotos = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(anydesk|teamviewer|rustdesk|ultraviewer|supremo|ammyy)' } | ForEach-Object { $_.ProcessName } | Select-Object -Unique)
    if ($remotos.Count) { $l.Add("Programa de acesso remoto aberto: $($remotos -join ', '). Se você não abriu, feche e desinstale: é por ele que alguém controlaria o PC.") } else { $ok.Add('nenhum programa de acesso remoto aberto') }
    try { $d = Get-Cacheado 'defender' 20 { Get-EstadoDefender }; if (-not $d.ok -and -not ($d.outro -and $d.outro.ligado)) { $l.Add('O antivírus está desligado.') } else { $ok.Add('antivírus ligado') } } catch { }
    return @{ problemas = @($l); ok = @($ok); fontes = @($f) }
}

function Invoke-ConferenciaAgente($Info) {
    # Roda sempre que uma verificação termina: o agente confere o resultado do antivírus e os sinais dele.
    $s = Get-SinaisInvasaoAgente
    $tipoTxt = 'rápida'; if ($Info.tipo -eq 'completa') { $tipoTxt = 'completa' }
    $partes = New-Object System.Collections.Generic.List[string]
    if (-not $Info.confirmada) { $partes.Add("a verificação $tipoTxt NÃO terminou de verdade; rode de novo") }
    elseif ("$($Info.resultado)" -match 'ameaca\(s\) encontrada') { $partes.Add("a verificação $tipoTxt encontrou ameaça") }
    $semSenha = @(Get-Protegidos | Where-Object { $_.estado -eq 'aguardando' }).Count
    if ($semSenha) { $partes.Add("$semSenha compactado(s) com senha ainda sem conferir (aba Antivírus, botão Conferir com senha)") }
    foreach ($p in $s.problemas) { $partes.Add($p) }
    if ($partes.Count) {
        $msg = "Conferencia depois da verificacao $($Info.tipo): $(@($partes) -join ' | ')"
        Write-LogAgente 'ALERTA' $msg
    } else {
        $msg = "Conferencia depois da verificacao $($Info.tipo): tudo certo ($(@($s.ok) -join ', '))"
        Write-LogAgente 'INFO' $msg
    }
    $a = Get-Agente
    $a.alertas = @($a.alertas) + [pscustomobject]@{ quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); nivel = $(if ($partes.Count) { 'ALERTA' } else { 'INFO' }); msg = "[Agente] $msg"
                                                    titulo = "Conferência do agente (verificação $tipoTxt)"; veredito = $(if ($partes.Count) { 'atencao' } else { 'info' }); explicacao = $(if ($partes.Count) { @($partes) -join ' ' } else { 'O antivírus terminou sem ameaças e eu não vi sinal de invasão.' }) }
    Add-PropAgente $a 'ultimaConferencia' $null
    $a.ultimaConferencia = @{ quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); tipo = $Info.tipo; confirmada = [bool]$Info.confirmada; problemas = @($partes) }
    $script:AgenteMudou = $true
    return @{ problemas = @($partes); ok = @($s.ok) }
}

# ---------- Relatórios ----------
function Get-LinhasLogHoje {
    $hoje = Get-Date -Format 'yyyy-MM-dd'
    if (-not (Test-Path $ArqLog)) { return @() }
    return @(Get-Content $ArqLog -Encoding UTF8 | Where-Object { $_.StartsWith($hoje) })
}
function New-RelatorioAgente {
    $a = Get-Agente; $hoje = Get-Date -Format 'yyyy-MM-dd'
    $linhas = @(Get-LinhasLogHoje)
    $alertas = @($linhas | Where-Object { $_ -match '^\S+ \S+ \[(ALERTA|CRITICO)\] ' -and $_ -notmatch '\[Agente\]' })
    $isolados = @($linhas | Where-Object { $_ -match '^\S+ \S+ \[ISOLADO\] ' })
    $acoesHoje = @($a.acoes | Where-Object { "$($_.quando)".StartsWith($hoje) })
    $cls = @($a.alertas | Where-Object { "$($_.quando)".StartsWith($hoje) })
    $falsos = @($cls | Where-Object { $_.veredito -eq 'falso-positivo' }).Count
    $graves = @($cls | Where-Object { $_.veredito -eq 'ameaca' })
    $pend = @($a.analises | Where-Object { $_.estado -eq 'pendente' })
    $txt = "Hoje o WebGuardian registrou $($linhas.Count) evento(s) e deu $($alertas.Count) alerta(s)"
    if ($cls.Count) { $txt += ": $falsos alarme(s) falso(s) conhecido(s), $($graves.Count) grave(s) e $($cls.Count - $falsos - $graves.Count) para conferir" }
    $txt += ". $($isolados.Count) item(ns) foram isolados"
    if ($pend.Count) { $txt += " e $($pend.Count) espera(m) a sua decisão" }
    $txt += '.'
    if ($acoesHoje.Count) { $txt += " O agente agiu sozinho $($acoesHoje.Count) vez(es)." } else { $txt += ' O agente não precisou agir sozinho.' }
    $dest = New-Object System.Collections.Generic.List[string]
    foreach ($an in @($pend | Sort-Object { -[int]$_.confianca } | Select-Object -First 3)) { $dest.Add("Decida o item #$($an.itemId) ($($an.titulo)): recomendo $((@{ apagar = 'apagar'; liberar = 'liberar'; manter = 'manter isolado' })[$an.recomendacao]) ($($an.confianca)% de confiança).") }
    foreach ($g in @($graves | Select-Object -First 3)) { $dest.Add("$($g.titulo): $($g.explicacao)") }
    if (@($cls | Where-Object { $_.msg -match 'BEM-SUCEDIDO' }).Count) { $dest.Add('Troque a senha da conta que entrou pela rede, usando outro aparelho.') }
    try { $def = Get-Cacheado 'defender' 20 { Get-EstadoDefender }; if (-not $def.ok -and -not ($def.outro -and $def.outro.ligado)) { $dest.Add('Religue o antivírus: o PC está sem proteção em tempo real.') } } catch { }
    if (-not $dest.Count) { $dest.Add('Nada para você fazer hoje.') }
    $r = [pscustomobject]@{ id = (New-IdAgente 'r'); data = $hoje; periodo = (Get-Date -Format 'dd/MM/yyyy'); titulo = "Resumo de $(Get-Date -Format 'dd/MM')"
                            quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); resumo = $txt; destaques = @($dest)
                            numeros = [pscustomobject]@{ eventos = $linhas.Count; alertas = $alertas.Count; isolados = $isolados.Count; acoesAuto = $acoesHoje.Count } }
    $a.relatorios = @(@($a.relatorios) | Where-Object { $_.data -ne $hoje }) + $r   # um por dia: "Gerar agora" refaz o de hoje
    $script:AgenteMudou = $true; Save-Agente
    return $r
}

# ---------- O campo "agente" do /api/estado ----------
function Get-EstadoAgente {
    $a = Get-Agente; $lim = (Get-Date).AddHours(-24)
    $data = { param($s) try { [datetime]::ParseExact("$s", 'yyyy-MM-dd HH:mm:ss', $null) } catch { [datetime]::MinValue } }
    $an24 = @($a.analises | Where-Object { (& $data $_.quando) -gt $lim })
    $al24 = @($a.alertas | Where-Object { (& $data $_.quando) -gt $lim -and $_.msg -notmatch '^#\d+ \[' })
    $tempos = @($an24 | ForEach-Object { $t0 = & $data $_.itemQuando; $t1 = & $data $_.quando; if ($t0 -gt [datetime]::MinValue) { [Math]::Max(0, ($t1 - $t0).TotalSeconds) } })
    $tm = 0; if ($tempos.Count) { $tm = [int](($tempos | Measure-Object -Average).Average) }
    $hoje = Get-Date -Format 'yyyy-MM-dd'
    return @{
        agente = @{ ativo = $true; pausado = [bool]$a.pausado; modo = "$($a.modo)"; modelo = 'Local, por regras (não usa a internet)'
                    privacidade = 'Tudo fica neste PC: o agente lê os registros do WebGuardian aqui mesmo e não envia nada para a internet, nem metadados.'
                    ultimaAnalise = "$($a.ultimaAnalise)" }
        numeros = @{ analisados24h = ($an24.Count + $al24.Count); pendentes = @($a.analises | Where-Object { $_.estado -eq 'pendente' }).Count
                     acoesAuto24h = @($a.acoes | Where-Object { (& $data $_.quando) -gt $lim }).Count; tempoMedioSeg = $tm }
        analises = @($a.analises | Select-Object -Last 60 | ForEach-Object { @{ id = $_.id; itemId = "$($_.itemId)"; tipo = $_.tipo; titulo = $_.titulo; alvo = $_.alvo; quando = $_.quando
                     veredito = $_.veredito; confianca = [int]$_.confianca; recomendacao = $_.recomendacao; estado = $_.estado; resumo = $_.resumo; evidencias = @($_.evidencias) } })
        acoes = @($a.acoes | Select-Object -Last 50 | Sort-Object quando -Descending | ForEach-Object { @{ id = $_.id; quando = $_.quando; acao = $_.acao; alvo = $_.alvo; motivo = $_.motivo; estado = $_.estado; reversivel = [bool]$_.reversivel } })
        relatorios = @($a.relatorios | Sort-Object quando -Descending | ForEach-Object {
                     $p = $_.periodo; $t = $_.titulo; if ($_.data -eq $hoje) { $p = 'Hoje'; $t = 'Resumo de hoje' }
                     @{ id = $_.id; periodo = $p; titulo = $t; quando = $_.quando; resumo = $_.resumo; destaques = @($_.destaques)
                        numeros = @{ eventos = $_.numeros.eventos; alertas = $_.numeros.alertas; isolados = $_.numeros.isolados; acoesAuto = $_.numeros.acoesAuto } } })
        regras = @($RegrasAgente.Keys | ForEach-Object { @{ id = $_; nome = $RegrasAgente[$_].nome; descricao = $RegrasAgente[$_].descricao; ligada = [bool]$a.regras.$_ } })
        sugestoes = @('Está tudo bem?', 'O que aconteceu hoje?', 'Tem decisão pendente?', 'Preciso trocar alguma senha?', 'Quem entrou no PC hoje?', 'Quais programas estão conectados?')
    }
}

# ---------- Ações do agente pedidas pelo painel ----------
function Invoke-AcaoAgente([string]$Acao, [string]$Id, $Valor) {
    $a = Get-Agente
    switch ($Acao) {
        'agenteSeguir' {
            $an = @($a.analises | Where-Object { $_.id -eq $Id }) | Select-Object -First 1
            if (-not $an) { return 'Erro: analise nao encontrada.' }
            if ($an.estado -ne 'pendente') { return 'Esse item ja foi decidido.' }
            if ($an.recomendacao -ne 'manter') { return "Use o botao $(if ($an.recomendacao -eq 'apagar') { 'Apagar ameaca' } else { 'Liberar' }) do item #$($an.itemId)." }
            $an.estado = 'decidida'; $an.decisao = 'manter'; Save-Agente
            Write-LogAgente 'INFO' "Item #$($an.itemId) mantido isolado a pedido do usuario"
            return "Combinado: o item #$($an.itemId) continua isolado. Você pode liberar ou apagar depois." }
        'agenteDesfazer' {
            $x = @($a.acoes | Where-Object { $_.id -eq $Id }) | Select-Object -First 1
            if (-not $x) { return 'Erro: acao nao encontrada.' }
            if ($x.estado -ne 'ativa' -or -not $x.reversivel) { return 'Essa acao nao pode mais ser desfeita.' }
            $r = switch ($x.tipo) {
                'rede'  { Invoke-RestaurarRede }
                default { if ($x.itemId) { Invoke-AcaoItem 'liberar' "$($x.itemId)" } else { 'Nada a desfazer.' } }
            }
            $x.estado = 'desfeita'; Save-Agente
            Write-LogAgente 'INFO' "Acao automatica desfeita pelo usuario: $($x.acao) ($($x.alvo))"
            return "Desfeito: $($x.acao). $r" }
        'agenteModo' {
            $m = "$Valor"; if ($ModosAgente -notcontains $m) { return 'Erro: modo invalido.' }
            $a.modo = $m; Save-Agente; Write-LogAgente 'INFO' "Nivel de autonomia do agente: $m"
            return "Agente em modo $(@{ sugere = '"Só sugere"'; emergencia = '"Age em emergência"'; automatico = '"Automático"' }[$m])." }
        'agenteRegra' {
            if (-not $RegrasAgente.Contains($Id)) { return 'Erro: regra invalida.' }
            $ligar = ($Valor -eq $true -or "$Valor" -eq 'true')
            $a.regras.$Id = $ligar; Save-Agente; Write-LogAgente 'INFO' "Regra de emergencia '$Id' $(if ($ligar) { 'ligada' } else { 'desligada' })"
            return "Regra $(if ($ligar) { 'ligada' } else { 'desligada' }): $($RegrasAgente[$Id].nome)." }
        'agentePausar'  { $a.pausado = $true; Save-Agente; Write-LogAgente 'INFO' 'Agente pausado pelo usuario'; return 'Agente pausado. O WebGuardian continua protegendo normalmente.' }
        'agenteRetomar' { $a.pausado = $false; Save-Agente; Write-LogAgente 'INFO' 'Agente retomado pelo usuario'; return 'Agente retomado.' }
        'agenteRelatorio' { $r = New-RelatorioAgente; return "Relatorio gerado: $($r.titulo)." }
    }
    return 'Acao desconhecida.'
}

# ---------- Conversa (POST /api/agente/chat) ----------
$GlossarioAgente = [ordered]@{
    'isolad|quarentena' = 'Isolar é prender sem apagar: o WebGuardian congela o programa, desativa a tarefa ou guarda o arquivo num lugar seguro até você decidir.'
    'liberar'           = 'Liberar desfaz o isolamento: você diz que era seguro. O Windows pede a sua confirmação, e o programa entra na lista de confiáveis.'
    'apagar'            = 'Apagar ameaça elimina o item isolado de vez. Arquivos do Windows ou assinados por empresa nunca são apagados.'
    'assinatura'        = 'Assinatura digital mostra quem fez o programa e garante que ninguém o alterou. Sem assinatura não quer dizer vírus, mas não dá para saber de onde veio.'
    'proxy'             = 'Proxy é um intermediário: se alguém configura um, todo o seu acesso à internet passa por ele, que pode ler ou trocar o que você vê.'
    'hosts'             = 'O arquivo hosts diz ao Windows para onde levar cada site. Uma linha nova pode fazer o site do banco abrir num endereço falso.'
    'dns'               = 'DNS traduz nomes de sites em endereços. Trocar o DNS pode levar você a sites falsos.'
    'rdp|area de trabalho remota|acesso remoto' = 'A Área de Trabalho Remota deixa alguém controlar o PC à distância. Se você não usa, deve ficar desligada.'
    'forca bruta'       = 'Força bruta é tentar muitas senhas seguidas até acertar. O WebGuardian bloqueia o endereço depois de 5 erros em 10 minutos.'
    'confianca'         = 'A confiança é o quanto as pistas combinam com uma ameaça conhecida: assinatura, pasta, conexões e o motivo do isolamento.'
    'agente'            = 'Eu sou o agente do WebGuardian: analiso o que ele isola, recomendo decisões, converso e, se você deixar, ajo sozinho em emergência. Funciono só neste PC, por regras, sem internet.'
    'firewall'          = 'O firewall é a porta do PC para a rede: decide quem pode entrar e sair. O WebGuardian usa o firewall do Windows para bloquear endereços e programas.'
    'falso positivo|alarme falso' = 'Alarme falso é quando o WebGuardian avisa de algo que era seu e seguro, como o mesmo teclado ligado em outra porta. Eu reconheço os casos conhecidos e digo quando é um.'
    'extensao|extensoes' = 'Extensão é um complemento do navegador. As boas ajudam; as ruins leem o que você digita e os sites que abre. Instale só das lojas oficiais.'
    'tarefa agendada|tarefas agendadas' = 'Tarefa agendada é algo que o Windows roda sozinho num horário ou ao ligar. Programas legítimos usam; vírus também, para voltar depois de reiniciar.'
    'servico|servicos' = 'Serviço é um programa que roda escondido desde que o Windows liga, sem janela. Por isso o WebGuardian confere cada serviço novo.'
    'inicializacao' = 'Inicialização são os programas que abrem sozinhos quando você entra no Windows.'
    'phishing|golpe' = 'Golpe (phishing) é uma mensagem ou site falso que imita banco, loja ou governo para roubar senha e dinheiro. Na dúvida, abra o site digitando o endereço você mesmo.'
    'logon remoto|acesso pela rede' = 'Logon remoto é entrar no PC pela rede, sem estar na frente dele. Vindo da internet e bem-sucedido, é sinal de invasão.'
    'modo|autonomia|emergencia|so sugere|automatico' = 'Autonomia é o quanto eu posso agir sozinho. "Só sugere": eu só recomendo. "Age em emergência": executo as regras de emergência ligadas e aviso. "Automático": também mantenho isolado o que tem confiança muito alta. Liberar e apagar sempre ficam com você.'
}
function Get-ResumoAgente {
    $a = Get-Agente; $l = New-Object System.Collections.Generic.List[string]
    $q = @(Get-Quarentena | Where-Object { $_.Estado -eq 'ISOLADO' })
    $def = $null; try { $def = Get-Cacheado 'defender' 20 { Get-EstadoDefender } } catch { }
    $semAv = $def -and -not $def.ok -and -not ($def.outro -and $def.outro.ligado)
    $hoje = Get-Date -Format 'yyyy-MM-dd'
    $cls = @($a.alertas | Where-Object { "$($_.quando)".StartsWith($hoje) })
    $graves = @($cls | Where-Object { $_.veredito -eq 'ameaca' })
    $ativas = @($a.acoes | Where-Object { $_.estado -eq 'ativa' -and $_.reversivel })
    if (-not $q.Count -and -not $graves.Count -and -not $semAv -and -not (Test-Path $ArqRede)) { $l.Add('Sim, está tudo em ordem: nada esperando decisão e nenhum alerta grave hoje.') }
    else { $l.Add('Quase tudo em ordem, mas tem coisa para você ver:') }
    if ($q.Count) { $l.Add("• $($q.Count) item(ns) isolado(s) esperando a sua decisão (aba Decisões).") }
    foreach ($g in @($graves | Select-Object -First 3)) { $l.Add("• Grave: $($g.titulo). $($g.explicacao)") }
    if ($semAv) { $l.Add('• O antivírus está desligado: religue em Segurança do Windows.') }
    if (Test-Path $ArqRede) { $l.Add('• O PC está desconectado da internet (reconecte pelo botão no topo quando for seguro).') }
    if ($ativas.Count) { $l.Add("• $($ativas.Count) ação(ões) automática(s) do agente ainda ativa(s) (aba Agente IA > Ações automáticas).") }
    $l.Add("Hoje: $($cls.Count) alerta(s), $(@($cls | Where-Object { $_.veredito -eq 'falso-positivo' }).Count) deles alarme falso conhecido.")
    if ($a.pausado) { $l.Add('Estou pausado: não analiso nem ajo até você retomar.') }
    return ($l -join "`n")
}
# ---------- Entendimento da mensagem (local, por regras, sem internet) ----------
# A mensagem vira palavras sem acento. Cada palavra é comparada com as palavras-chave de cada assunto,
# aceitando erros de digitação (1 letra trocada, faltando, sobrando ou invertida; 2 nas palavras longas).
# O que a mensagem não diz vem da conversa: o painel devolve em "anterior" o assunto, o item citado,
# o período e a oferta da resposta anterior ("e ontem?", "por quê?", "fui eu", "sim").
if (-not ('Guardiao.Texto' -as [type])) {
    Add-Type -Namespace Guardiao -Name Texto -MemberDefinition @'
public static int Distancia(string a, string b) {
    int n = a.Length, m = b.Length; int[,] d = new int[n + 1, m + 1];
    for (int i = 0; i <= n; i++) d[i, 0] = i;
    for (int j = 0; j <= m; j++) d[0, j] = j;
    for (int i = 1; i <= n; i++) for (int j = 1; j <= m; j++) {
        int c = a[i - 1] == b[j - 1] ? 0 : 1;
        d[i, j] = System.Math.Min(System.Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + c);
        if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) d[i, j] = System.Math.Min(d[i, j], d[i - 2, j - 2] + 1);
    }
    return d[n, m];
}
public static bool Parecida(string palavra, string chave) {
    if (palavra == chave) return true;
    if (chave.Length >= 4 && palavra.StartsWith(chave)) return true;
    if (chave.Length < 5 || palavra.Length < 4) return false;
    int tol = chave.Length >= 8 ? 2 : 1;
    for (int k = chave.Length - tol; k <= chave.Length + tol; k++) {
        if (k < 1 || k > palavra.Length) continue;
        if (Distancia(palavra.Substring(0, k), chave) <= tol) return true;
    }
    return false;
}
'@
}

# "palavra:peso" (a palavra vale como começo: "conect" pega "conectado"); "duas_palavras:peso" é frase exata
$IntencoesAgente = [ordered]@{
    nao_fui_eu    = 'desconheco:5 nao_fui_eu:6 nao_fui:5 nao_reconheco:6 nao_conheco:5 nem_conheco:5 nao_instalei:6 nao_baixei:6 nao_era_eu:6 nao_e_meu:5 nao_e_minha:5 nao_sei_o_que_e:4 nunca_vi:4 nao_liguei:5 nao_conectei:5 nao_mexi:5 nao_cliquei:5'
    fui_eu        = 'fui_eu:6 eu_que:4 era_eu:6 eu_mesmo:4 eu_mesma:4 eu_instalei:6 eu_baixei:6 eu_conectei:6 eu_liguei:5 eu_mexi:5 eu_cliquei:5 reconheco:4 e_meu:4 e_minha:4 sou_eu:5 eu_troquei:5'
    incidente     = 'hackead:4 hacker:4 hackear:4 invadi:4 invad:4 invas:4 invasor:4 roubaram:3 clonaram:3 clonad:3 sequestr:3 ransomware:4 resgate:2 medo:3 preocupad:3 assustad:3 estranho:2 esquisit:2 espiona:3 espiao:3 controlando:3 mexendo:2 golpe:2 golpista:3 alguem_mexendo:4 mouse_sozinho:4 mexendo_sozinho:4 abrindo_sozinho:4 fui_hackeado:5 fui_invadido:5'
    status        = 'situacao:3 status:3 seguro:2 segura:2 protegido:3 protegida:3 problema:2 problemas:2 risco:2 tudo_bem:3 tudo_certo:3 tudo_ok:3 tudo_em_ordem:3 como_esta:2 como_estamos:3 como_ta:2 como_vai:2 ta_tudo:2 esta_tudo:2 como_anda:2 ta_seguro:3 estou_seguro:3 algum_problema:3'
    saudacao      = 'oi:3 ola:3 opa:2 eai:3 salve:2 hey:2 bom_dia:3 boa_tarde:3 boa_noite:3 e_ai:3'
    agradece      = 'obrigad:4 valeu:4 vlw:4 brigad:4 agradec:4 obg:4 thanks:3 tmj:3'
    sim           = 'sim:4 quero:3 claro:3 ok:2 okay:2 beleza:2 blz:2 manda:2 mostra:3 mostre:3 bora:2 pode_ser:3 aham:3 uhum:3 isso_mesmo:3 pode_mostrar:4 pode:1'
    nao           = 'nao:3 negativo:3 agora_nao:4 deixa_pra_la:4 nao_precisa:4 dispenso:3'
    porque        = 'porque:4 motivo:4 razao:4 causa:4 pq:4 por_que:4 por_qual:3 pra_que:2 como_assim:2'
    detalhe       = 'detalhe:4 detalhes:4 detalha:4 detalhar:4 aprofund:4 explica_melhor:4 mais_info:3 fala_mais:4 conta_mais:4 nao_entendi:3 entendi_nao:3 mais_coisa:3 completo:2 lista_toda:3 todos:1 todas:1'
    liberar       = 'liberar:4 libera:4 libero:4 desbloque:3 desisol:4 confiar:3 confiavel:3 posso_usar:4 e_seguro:3 posso_abrir:4 posso_confiar:4'
    apagar        = 'apagar:4 apaga:4 apago:4 excluir:4 exclui:4 deletar:4 deleta:4 remover:4 remove:4 eliminar:4 livrar:3 jogar_fora:4'
    senha         = 'senha:4 senhas:4 vazou:3 vazament:3 vazad:3 conta_do_banco:2 minhas_contas:2'
    entradas      = 'entrou:4 entraram:4 entrada:3 entradas:3 acessou:3 acessaram:3 login:3 logon:3 logou:3 logaram:3 ligou:2 ligaram:2 quem_usou:4 quem_mexeu:4 quem_ligou:4 quem_entrou:4 usou_o_pc:4 mexeu_no_pc:4'
    decisoes      = 'decis:4 decid:3 pendent:4 pendenc:4 isolad:3 quarentena:4 esperando:2 aguardando:2 preciso_fazer:3 tenho_que_fazer:3 o_que_faco:3 o_que_eu_faco:3 resolver:2'
    acoes         = 'agiu:4 voce_fez:4 fez_sozinho:5 acoes:3 acao_automatica:4 acoes_automaticas:4 automaticamente:3 congelou:4 desconectou:2 bloqueou:2 voce_bloqueou:4 voce_desconectou:4 voce_congelou:4'
    hoje          = 'aconteceu:4 acontecendo:3 ocorreu:4 ocorrido:3 resumo:4 relatorio:4 novidade:4 novidades:4 eventos:3 movimento:2 balanco:3 historico:3 registro:2 registros:2 log:3'
    ultimo_alerta = 'alerta:3 alertas:2 aviso:3 avisos:2 notificacao:4 notificacoes:3 apareceu:3 popup:4 pop_up:4 janelinha:3 ultimo:1 ultima:1 ultimo_alerta:4 ultimo_aviso:4 o_que_foi_isso:4 que_aviso:3 que_alerta:3'
    conexoes      = 'conect:4 conexao:4 conexoes:4 internet:2 online:2 transmit:3 enviando:3 mandando_dados:4 baixando:2 trafego:3 dados:1 programas:1 programa:1 servidor:1 site:1 sites:1'
    varrer_completa = 'antivirus_completo:7 varredura_total:7 verificacao_total:7 varredura_completa:8 verificacao_completa:8 scan_completo:8 analise_completa:7 varre_tudo:7 verifica_tudo:7 verificar_tudo:7 escaneia_tudo:7 escanear_tudo:7'
    varrer_rapida = 'varredura_rapida:7 verificacao_rapida:7 scan_rapido:7 faz_uma_varredura:6 faca_uma_varredura:6 fazer_uma_varredura:6 roda_uma_varredura:6 rode_uma_varredura:6 rodar_uma_varredura:6 inicia_uma_varredura:6 iniciar_uma_varredura:6 faz_uma_verificacao:6 faca_uma_verificacao:6 roda_o_antivirus:6 rode_o_antivirus:6 rodar_o_antivirus:6 passa_o_antivirus:6 passar_o_antivirus:6 escaneia_o_pc:6 escanear_o_pc:6 verifica_o_pc:6 verificar_o_pc:6 procura_virus:6 procurar_virus:6 procure_virus:6 faz_um_scan:6 faca_um_scan:6 varre_o_pc:6 varrer_o_pc:6'
    antivirus     = 'antivirus:4 defender:4 virus:3 avast:4 kaspersky:4 norton:4 mcafee:4 avg:4 eset:4 bitdefender:4 protecao:2 malware:3 varredura:3 verificacao:2 escanear:3 escaneamento:3 scan:3 tempo_real:3'
    bloqueios     = 'bloque:3 bloqueado:4 bloqueados:4 firewall:4 ip:4 ips:4 endereco:3 enderecos:3 banido:3'
    dispositivos  = 'teclado:4 pendrive:4 pen_drive:4 usb:4 mouse:2 celular:3 dispositivo:4 dispositivos:4 hd_externo:4 aparelho:2 aparelhos:2 porta:2 plugue:3 pluguei:3 espetei:3 conectei:1'
    rede          = 'desconectad:4 sem_internet:5 reconect:4 internet_caiu:5 caiu_a_internet:5 internet_nao:4 cade_a_internet:5 voltar_a_internet:4 religar_a_internet:5 wifi:2 wi_fi:2'
    controle      = 'pausar:4 pausa:2 pause:3 retomar:4 retoma:3 autonomia:4 modo:2 desligar_voce:5 te_desligar:5 regra:2 regras:2 emergencia:2 automatico:2 so_sugere:4'
    ajuda         = 'ajuda:4 ajudar:3 help:3 comandos:4 funciona:2 funcionalidades:3 pode_fazer:4 consegue_fazer:4 sabe_fazer:4 o_que_voce_faz:5 quem_e_voce:5 quem_voce_e:5 o_que_voce_e:5 opcoes:2 menu:2'
}
# Assuntos que só fazem sentido dentro da conversa (respondem à mensagem anterior)
$ConversaAgente = @('nao_fui_eu', 'fui_eu', 'saudacao', 'agradece', 'sim', 'nao', 'porque', 'detalhe', 'liberar', 'apagar')
$PerguntaIntencao = @{ status = 'Está tudo bem?'; incidente = 'Fui invadido?'; senha = 'Preciso trocar alguma senha?'; entradas = 'Quem entrou no PC hoje?'
    decisoes = 'Tem decisão pendente?'; acoes = 'O que você fez sozinho?'; hoje = 'O que aconteceu hoje?'; ultimo_alerta = 'Qual foi o último aviso?'
    conexoes = 'Quais programas estão conectados?'; antivirus = 'Como está o antivírus?'; bloqueios = 'Tem IP bloqueado?'; dispositivos = 'Que dispositivos USB estão ligados?'
    rede = 'Por que estou sem internet?'; controle = 'Qual é a minha autonomia?'; ajuda = 'O que você sabe fazer?'
    varrer_rapida = 'Faz uma varredura rápida'; varrer_completa = 'Faz uma varredura completa' }
$AssuntoIntencao = @{ status = 'a situação geral do PC'; incidente = 'sinais de invasão'; senha = 'trocar senhas'; entradas = 'quem entrou no PC'
    decisoes = 'as decisões pendentes'; acoes = 'o que eu fiz sozinho'; hoje = 'o que aconteceu'; ultimo_alerta = 'o último aviso'
    conexoes = 'os programas conectados à internet'; antivirus = 'o antivírus'; bloqueios = 'os endereços bloqueados'; dispositivos = 'os dispositivos USB'
    rede = 'a internet desconectada'; controle = 'a minha autonomia'; ajuda = 'o que eu sei fazer'
    varrer_rapida = 'rodar uma verificação rápida do antivírus'; varrer_completa = 'rodar uma verificação completa do antivírus' }
# Programas que as pessoas costumam perguntar
$ProgramasAgente = [ordered]@{
    'anydesk|teamviewer|rustdesk|ultraviewer|supremo|ammyy' = 'é um programa de acesso remoto: deixa outra pessoa ver e controlar o seu PC. Golpistas pedem para instalar dizendo ser do banco ou do suporte. Se alguém pediu por telefone, feche, desinstale e não passe nenhum código.'
    'svchost'           = 'é um processo do Windows que roda serviços do sistema. Vários ao mesmo tempo é normal; desconfie só se estiver fora de C:\Windows\System32.'
    'powershell|cmd'    = 'é o terminal do Windows. Programas e o próprio WebGuardian usam, mas invasores também: o WebGuardian vigia os comandos dele.'
    'conhost'           = 'é a janela de console do Windows. Sozinho é inofensivo; com --headless ele roda outro programa escondido.'
    'rundll32|mshta|regsvr32|wscript|cscript|certutil|bitsadmin' = 'é uma ferramenta do Windows muito usada em ataques para rodar código escondido. O WebGuardian confere o que ela abre.'
    'explorer'          = 'é o Explorador de Arquivos e a barra de tarefas do Windows.'
    'msedge|chrome|firefox|opera|brave' = 'é um navegador de internet. É normal estar conectado; o risco está nas extensões e nos downloads.'
    'onedrive|dropbox|googledrive' = 'é um serviço de nuvem: sincroniza arquivos com a internet o tempo todo, o que é normal.'
}

function ConvertTo-TextoAgente([string]$Texto) {
    # " palavras sem acento " (os pontos só ficam dentro de números, como nos IPs)
    $x = (Remove-Acentos $Texto).ToLower() -replace '[^\w\s#\.]', ' ' -replace '(?<!\d)\.|\.(?!\d)', ' ' -replace '\s+', ' '
    return " $($x.Trim()) "
}
$script:IntencoesLidas = $null
function Get-IntencoesLidas {
    if ($script:IntencoesLidas) { return $script:IntencoesLidas }
    $r = [ordered]@{}
    foreach ($k in $IntencoesAgente.Keys) {
        $pal = New-Object System.Collections.Generic.List[object]; $fr = New-Object System.Collections.Generic.List[object]
        foreach ($p in ($IntencoesAgente[$k] -split '\s+')) {
            if (-not $p) { continue }
            $x = $p -split ':'; $peso = 1; if ($x.Count -gt 1) { $peso = [double]$x[1] }
            if ($x[0].Contains('_')) { $fr.Add(@{ t = " $($x[0].Replace('_', ' ')) "; p = $peso }) } else { $pal.Add(@{ t = $x[0]; p = $peso }) }
        }
        $r[$k] = @{ palavras = $pal; frases = $fr }
    }
    $script:IntencoesLidas = $r
    return $r
}
function Get-PontosAgente([string]$T) {
    # Devolve @{ intencao = pontos } só com o que pontuou
    $pal = @($T.Trim() -split ' ' | Where-Object { $_ })
    $pts = @{}
    $lidas = Get-IntencoesLidas
    foreach ($k in $lidas.Keys) {
        $s = 0
        foreach ($f in $lidas[$k].frases) { if ($T.Contains($f.t)) { $s += $f.p } }
        foreach ($w in $lidas[$k].palavras) { foreach ($p in $pal) { if ([Guardiao.Texto]::Parecida($p, $w.t)) { $s += $w.p; break } } }
        if ($s -gt 0) { $pts[$k] = $s }
    }
    if ($pts['nao_fui_eu'] -ge 4) { $pts.Remove('fui_eu') }
    return $pts
}
function Get-MelhorAgente($Pts, [bool]$Topico) {
    $m = $null; $v = 0
    foreach ($k in $IntencoesAgente.Keys) {
        if (-not $Pts.ContainsKey($k)) { continue }
        if ($Topico -and $ConversaAgente -contains $k) { continue }
        if ($Pts[$k] -gt $v) { $m = $k; $v = $Pts[$k] }
    }
    return @{ intencao = $m; pontos = $v }
}
function Get-RotuloPeriodo([string]$P) { switch ($P) { 'ontem' { return 'Ontem' } 'semana' { return 'Nos últimos 7 dias' } default { return 'Hoje' } } }
function Get-EntidadesAgente([string]$T, [string]$Original) {
    $e = @{ periodo = ''; hora = $null; ip = ''; item = ''; programa = ''; pronome = $false; seguimento = $false; termo = '' }
    if ($T -match ' (ontem) ') { $e.periodo = 'ontem' }
    elseif ($T -match ' (semana|7 dias|sete dias|ultimos dias|esses dias|estes dias|ultimamente|anteontem) ') { $e.periodo = 'semana' }
    elseif ($T -match ' (hoje|hj|agora|ate agora) ') { $e.periodo = 'hoje' }
    if ($T -match ' as (\d{1,2})( ?h| horas| hora|:\d\d)?\b' -and [int]$Matches[1] -le 23) { $e.hora = [int]$Matches[1] }
    elseif ($T -match ' (\d{1,2}) ?h\b' -and [int]$Matches[1] -le 23) { $e.hora = [int]$Matches[1] }
    $mi = [regex]::Match($Original, '\b(\d{1,3}(?:\.\d{1,3}){3})\b'); if ($mi.Success) { $e.ip = $mi.Groups[1].Value }
    if ($T -match '#\s?(\d{1,6})\b') { $e.item = $Matches[1] } elseif ($T -match ' (item|numero|n) (\d{1,6}) ') { $e.item = $Matches[2] }
    if ($T -match ' (isso|esse|essa|este|esta coisa|ele|ela|dele|dela|aquilo|aquele|aquela|nisso|disso) ') { $e.pronome = $true }
    if ($T -match '^ (e|mas|entao|e quanto|e sobre|e o|e a|e os|e as|e no|e na) ') { $e.seguimento = $true }
    $q = [regex]::Match($T, ' (?:o que e|o que sao|que e|que sao|o que significa|significa|quer dizer|como funciona|pra que serve|para que serve|o que faz) (?:o |a |os |as |um |uma )?([a-z0-9][\w\. ]{1,40}?) ?$')
    if ($q.Success) { $e.termo = $q.Groups[1].Value.Trim() }
    if ($e.termo -match '^(isso|esse|essa|este|esta|ele|ela|aquilo|aquele|aquela|esse aviso|esse alerta|isso ai|isto)$') { $e.termo = '' }
    return $e
}
function Get-NomesProgramaAgente([bool]$ComConexoes) {
    # Nomes de programas que o WebGuardian conhece agora (sem .exe, minúsculos)
    $n = @{}
    $add = { param($x) $b = "$x".Trim().ToLower(); if ($b -match '^(.+)\.(exe|dll|ps1|bat|cmd|vbs|js|scr|msi|sys)$') { $b = $Matches[1] }; if ($b.Length -ge 3 -and $b -match '^[a-z][\w\.\-]*$') { $n[$b] = $true } }
    foreach ($q in @(Get-Quarentena)) { try { & $add ([IO.Path]::GetFileName("$($q.Alvo)")) } catch { } }
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { & $add $p.ProcessName }
    if ($ComConexoes) { try { $cx = Get-Cacheado 'conexoes' 8 { Get-ConexoesExternas }; foreach ($c in @($cx | Where-Object { $_ -and $_.pid })) { & $add $c.nome } } catch { } }
    foreach ($k in $ProgramasAgente.Keys) { foreach ($x in $k -split '\|') { $n[$x] = $true } }
    foreach ($x in 'system', 'idle', 'registry', 'memory', 'secure', 'services', 'csrss', 'smss', 'wininit') { $n.Remove($x) }
    return $n
}
function Find-ProgramaAgente([string]$T, [bool]$ComConexoes) {
    $nomes = Get-NomesProgramaAgente $ComConexoes
    foreach ($p in @($T.Trim() -split ' ' | Where-Object { $_.Length -ge 4 })) {
        $p2 = $p -replace '\.exe$', ''
        if ($nomes.ContainsKey($p2)) { return $p2 }
    }
    return ''
}
function New-RespostaAgente([string]$Texto, $Fontes = @(), [string]$Intencao = '', [string]$Ref = '', [string]$Oferta = '', $Sugestoes = @(), [string]$Periodo = '') {
    return @{ resposta = $Texto; fontes = @($Fontes | Where-Object { $_ }); sugestoes = @($Sugestoes | Where-Object { $_ } | Select-Object -First 4)
              anterior = @{ intencao = $Intencao; ref = $Ref; oferta = $Oferta; periodo = $Periodo } }
}
function Get-LinhasLogPeriodo([string]$Periodo) {
    if (-not (Test-Path $ArqLog)) { return }
    $fim = (Get-Date).ToString('yyyy-MM-dd'); $ini = $fim
    if ($Periodo -eq 'ontem') { $ini = (Get-Date).AddDays(-1).ToString('yyyy-MM-dd'); $fim = $ini }
    elseif ($Periodo -eq 'semana') { $ini = (Get-Date).AddDays(-6).ToString('yyyy-MM-dd') }
    $r = New-Object System.Collections.Generic.List[string]
    foreach ($l in [IO.File]::ReadLines($ArqLog, [Text.Encoding]::UTF8)) {
        if ($l.Length -lt 19) { continue }
        $d = $l.Substring(0, 10)
        if ([string]::CompareOrdinal($d, $ini) -ge 0 -and [string]::CompareOrdinal($d, $fim) -le 0) { $r.Add($l) }
    }
    return $r.ToArray()
}
function Format-LinhaLogAgente([string]$Linha, [bool]$ComData) {
    $mm = [regex]::Match($Linha, '^(\d{4})-(\d\d)-(\d\d) (\d\d:\d\d):\d\d \[(\w+)\] (.*)$')
    if (-not $mm.Success) { return "• $Linha" }
    $q = $mm.Groups[4].Value; if ($ComData) { $q = "$($mm.Groups[3].Value)/$($mm.Groups[2].Value) $q" }
    $niv = @{ ALERTA = '(alerta) '; CRITICO = '(crítico) '; ISOLADO = '(isolado) ' }[$mm.Groups[5].Value]
    return "• $q $niv$($mm.Groups[6].Value)"
}

# ---------- Respostas sobre um item, um aviso, um programa ou um IP ----------
function Get-RespostaItemAgente([string]$ItemId, [string]$Modo) {
    $a = Get-Agente
    $an = @($a.analises | Where-Object { "$($_.itemId)" -eq $ItemId }) | Select-Object -Last 1
    $q = @(Get-Quarentena | Where-Object { "$($_.Id)" -eq $ItemId }) | Select-Object -First 1
    if (-not $an -and -not $q) { return New-RespostaAgente "Não achei o item #$ItemId. Os números ficam na aba Decisões, ao lado de cada item." @() 'decisoes' }
    $f = @(@{ tipo = 'análise'; id = "#$ItemId" }); $ref = "item:$ItemId"
    $tp = ''; if ($q) { $tp = $TiposAgente["$($q.Tipo)"]; if (-not $tp) { $tp = "$($q.Tipo)" } }
    if (-not $an) {
        return New-RespostaAgente "#$ItemId ${tp}: $($q.Alvo). Estado: $("$($q.Estado)".ToLower()), desde $($q.Quando).`nMotivo: $($q.Motivo)" $f 'item' $ref
    }
    $vt = @{ ameaca = 'provável ameaça'; suspeito = 'suspeito'; 'falso-positivo' = 'provável alarme falso' }[$an.veredito]
    $rc = @{ apagar = 'apagar a ameaça'; liberar = 'liberar o item'; manter = 'manter isolado e observar' }[$an.recomendacao]
    $decidido = ($an.estado -ne 'pendente') -or ($q -and "$($q.Estado)" -ne 'ISOLADO')
    $estadoTxt = if ($q) { "$($q.Estado)".ToLower() } else { "$($an.estado)" }
    $sug = @('Por quê?', 'Fui eu', 'Não fui eu', 'Mais detalhes')
    switch ($Modo) {
        'liberar' {
            if ($decidido) { return New-RespostaAgente "O #$ItemId já foi decidido (está $estadoTxt)." $f 'item' $ref }
            if ($an.recomendacao -eq 'liberar') { return New-RespostaAgente "Pode liberar o #$ItemId se você reconhece o que é. $($an.resumo) O Windows vai pedir a sua confirmação." $f 'item' $ref }
            return New-RespostaAgente "Eu não liberaria o #$($ItemId): $vt ($($an.confianca)% de confiança). $($an.resumo) Só libere se tiver certeza de onde ele veio." $f 'item' $ref '' @('Por quê?', 'Fui eu', 'Não fui eu')
        }
        'apagar' {
            if ($decidido) { return New-RespostaAgente "O #$ItemId já foi decidido (está $estadoTxt)." $f 'item' $ref }
            if ($an.recomendacao -eq 'apagar') { return New-RespostaAgente "Sim, recomendo apagar o #$ItemId. $($an.resumo) Apagar não tem volta, por isso o painel pede a sua confirmação." $f 'item' $ref }
            return New-RespostaAgente "Apagar o #$ItemId não é necessário agora: a minha recomendação é $rc. Isolado, ele não faz mal. Apague se tiver certeza de que não é seu." $f 'item' $ref
        }
        'fui_eu' {
            if ($decidido) { return New-RespostaAgente "Certo. O #$ItemId já foi decidido (está $estadoTxt), então não há nada a fazer." $f 'item' $ref }
            if ($an.veredito -eq 'ameaca') { return New-RespostaAgente "Mesmo tendo sido você, eu não liberaria o #$($ItemId): $($an.resumo) Se veio de um site oficial e você tem certeza, use o botão Liberar no item; o Windows pede a sua confirmação." $f 'item' $ref }
            return New-RespostaAgente "Então é seu: pode liberar o #$ItemId pelo botão Liberar no item (o Windows pede a sua confirmação). Se o programa tem assinatura digital válida ou vem de fonte confiável, ele fica na lista de confiáveis por 30 dias; senão, vale só desta vez e, da próxima vez que eu o analisar, peço a sua avaliação de novo. Se é um programa sem assinatura que você usa sempre, o botão Exceção no item o coloca na lista de exceções (o Windows pede a sua confirmação)." $f 'item' $ref
        }
        'nao_fui_eu' {
            $l = New-Object System.Collections.Generic.List[string]
            $l.Add("Então deixe o #$ItemId isolado: assim ele não faz mal.")
            if ($an.recomendacao -eq 'apagar') { $l.Add('Recomendo apagar pelo botão Apagar ameaça no item.') }
            switch ("$($an.tipo)") {
                'IP'            { if ("$($q.Motivo)" -match 'BEM-SUCEDIDO') { $l.Add('Alguém entrou pela rede: troque a senha da sua conta do Windows usando outro aparelho.') } else { $l.Add('O endereço continua bloqueado no firewall.') } }
                'Usuario'       { $l.Add('A conta nova continua desativada. Se você não a criou, apague.') }
                'Administrador' { $l.Add('A conta perdeu o poder de administrador. Troque a sua senha do Windows.') }
                { $_ -in 'Proxy', 'Hosts', 'DNS' } { $l.Add("Troque as senhas dos sites que você usou desde $($an.itemQuando), usando outro aparelho.") }
                { $_ -in 'Processo', 'Arquivo', 'Servico', 'Tarefa', 'Inicializacao', 'Ameaca' } { $l.Add('Rode uma verificação completa do antivírus.') }
                'RDP'           { $l.Add('Deixe a Área de Trabalho Remota desligada.') }
            }
            return New-RespostaAgente ($l -join ' ') $f 'item' $ref
        }
        'porque' {
            $mot = if ($q) { "$($q.Motivo)" } else { "$($an.resumo)" }
            $ev = @($an.evidencias | ForEach-Object { "• $_" }) -join "`n"
            return New-RespostaAgente "O WebGuardian isolou o #$ItemId porque: $mot`nO que eu vi:`n$ev`nPor isso considero $vt, com $($an.confianca)% de confiança." $f 'item' $ref '' @('Fui eu', 'Não fui eu')
        }
    }
    $ev = @($an.evidencias | ForEach-Object { "• $_" }) -join "`n"
    $txt = "#$($ItemId) $($an.titulo): $vt, com $($an.confianca)% de confiança.`n$($an.resumo)`nO que eu vi:`n$ev`nRecomendação: $rc."
    if ($Modo -eq 'detalhe' -and $q) { $txt += "`nAlvo: $($q.Alvo)`nMotivo registrado: $($q.Motivo)`nIsolado em $($q.Quando); estado: $estadoTxt." }
    if ($decidido) { $sug = @() }
    return New-RespostaAgente $txt $f 'item' $ref '' $sug
}
function Get-RespostaAlertaAgente([string]$Quando, [string]$Modo) {
    $a = Get-Agente
    $x = @($a.alertas | Where-Object { "$($_.quando)" -eq $Quando }) | Select-Object -Last 1
    if (-not $x) { return New-RespostaAgente 'Não achei mais esse aviso nos meus registros.' }
    $ref = "alerta:$Quando"; $hh = "$Quando".Substring(11, 5); $msg = "$($x.msg)"
    switch ($Modo) {
        'fui_eu' {
            $t = 'Então não é preciso fazer nada. Obrigado por confirmar.'
            if ($x.veredito -eq 'ameaca') { $t = "Mesmo assim, atenção: $($x.explicacao)" }
            elseif ($msg -match '^\[USB\]') { $t = 'Então está tudo certo. Eu guardo o modelo: se ele for ligado em outra porta, reconheço.' }
            elseif ($msg -match 'Senha errada') { $t = 'Certo, senha digitada errada acontece. Se aparecerem muitas seguidas sem ser você, eu aviso.' }
            elseif ($msg -match '^\[Download\]') { $t = 'Tudo bem. Só abra se veio de um site oficial.' }
            elseif ($msg -match '^\[(Servico novo|Tarefa nova|Inicializacao nova)\]') { $t = 'Então deve ser do programa que você instalou. Se ele estiver isolado, libere em Decisões.' }
            elseif ($msg -match '^\[Extensao nova\]') { $t = 'Certo. Mantenha só extensões de lojas oficiais e de empresas que você conhece.' }
            return New-RespostaAgente $t @() 'alerta' $ref
        }
        'nao_fui_eu' {
            $t = "Então vale olhar com calma: $($x.explicacao) Se algo mais estranho acontecer, use Desconectar da internet no topo do painel."
            if ($msg -match '^\[USB\]') { $t = 'Desconecte esse dispositivo agora. Depois pergunte "o que aconteceu hoje?" para ver se ele fez alguma coisa.' }
            elseif ($msg -match 'BEM-SUCEDIDO') { $t = 'Troque a senha dessa conta agora, usando outro aparelho, e deixe o PC desconectado da internet até lá (botão no topo do painel).' }
            elseif ($msg -match 'Senha errada') { $t = 'Alguém tentou entrar no PC. Use uma senha forte e bloqueie a tela ao sair (tecla Windows + L).' }
            elseif ($msg -match '^\[Extensao nova\]') { $t = 'Remova a extensão no navegador e troque as senhas dos sites que você usou desde então.' }
            elseif ($msg -match '^\[Download\]') { $t = 'Apague o arquivo sem abrir.' }
            elseif ($msg -match '^\[(Servico novo|Tarefa nova|Inicializacao nova)\]') { $t = 'Deixe isolado em Decisões e rode uma verificação completa do antivírus.' }
            return New-RespostaAgente $t @() 'alerta' $ref '' @('O que aconteceu hoje?', 'Fui invadido?')
        }
    }
    $vt = @{ ameaca = 'grave'; suspeito = 'para conferir'; 'falso-positivo' = 'alarme falso conhecido'; info = 'só informação' }[$x.veredito]
    $txt = "${hh}: $($x.titulo) ($vt).`n$($x.explicacao)"
    if ($Modo -in 'porque', 'detalhe') { $txt += "`nO registro do WebGuardian diz: $msg" }
    $sug = @(); if ($x.veredito -ne 'falso-positivo' -and $x.veredito -ne 'info') { $sug = @('Fui eu', 'Não fui eu', 'Por quê?') }
    return New-RespostaAgente $txt @() 'alerta' $ref '' $sug
}
function Get-RespostaProgramaAgente([string]$Nome) {
    $a = Get-Agente; $l = New-Object System.Collections.Generic.List[string]; $f = @()
    foreach ($k in $ProgramasAgente.Keys) { if (" $($k -replace '\|', ' ') " -match " $([regex]::Escape($Nome)) ") { $l.Add("$Nome $($ProgramasAgente[$k])"); break } }
    $procs = @(Get-Process -Name $Nome -ErrorAction SilentlyContinue)
    if ($procs.Count) {
        $cam = "$(@($procs | Where-Object { $_.Path } | Select-Object -First 1).Path)"
        $ed = if ($cam) { Get-Editor $cam } else { '' }
        $edTxt = switch -Wildcard ($ed) { 'microsoft' { ', assinado pela Microsoft' } 'assinado:*' { ", assinado por $($ed.Substring(9))" } 'sem-assinatura' { ', SEM assinatura digital' } default { '' } }
        $l.Add("Está aberto agora ($($procs.Count) processo(s))$(if ($cam) { " em $cam" })$edTxt.")
    } else { $l.Add('Não está aberto agora.') }
    try {
        $cx = Get-Cacheado 'conexoes' 8 { Get-ConexoesExternas }
        $c = @($cx | Where-Object { $_ -and $_.pid -and "$($_.nome)".ToLower() -eq $Nome })
        if ($c.Count) { $l.Add("Conectado à internet: $(@($c | ForEach-Object { $_.destinos }) -join ', ')$(if (@($c | Where-Object { $_.suspeito }).Count) { ' (SUSPEITO: está numa pasta onde vírus costumam ficar)' }).") }
    } catch { }
    $qi = @(Get-Quarentena | Where-Object { "$($_.Alvo)" -match "(?i)(^|\\)$([regex]::Escape($Nome))(\.exe)?$" })
    foreach ($q in @($qi | Select-Object -Last 3)) { $l.Add("Item #$($q.Id) ($("$($q.Estado)".ToLower())): $($q.Motivo)"); $f += @{ tipo = 'análise'; id = "#$($q.Id)" } }
    $lim = (Get-Date).AddDays(-7).ToString('yyyy-MM-dd')
    $al = @($a.alertas | Where-Object { "$($_.quando)" -ge $lim -and "$($_.msg)" -match "(?i)\b$([regex]::Escape($Nome))\b" })
    if ($al.Count) { $u = $al[-1]; $l.Add("$($al.Count) aviso(s) com ele nos últimos 7 dias; o último às $("$($u.quando)".Substring(11, 5)) de $("$($u.quando)".Substring(8, 2))/$("$($u.quando)".Substring(5, 2)): $($u.titulo).") }
    elseif (-not $qi.Count) { $l.Add('O WebGuardian não deu nenhum aviso sobre ele nos últimos 7 dias.') }
    return New-RespostaAgente ($l -join "`n") $f 'programa' "programa:$Nome" '' @('Quais programas estão conectados?')
}
function Get-RespostaIpAgente([string]$Ip) {
    $l = New-Object System.Collections.Generic.List[string]; $f = @()
    $priv = $false; try { $priv = Test-IpPrivado $Ip } catch { }
    $l.Add($(if ($priv) { "$Ip é um endereço da sua rede local (roteador, outro PC, celular ou TV)." } else { "$Ip é um endereço da internet." }))
    foreach ($q in @(Get-Quarentena | Where-Object { $_.Tipo -eq 'IP' -and "$($_.Alvo)" -eq $Ip })) { $l.Add("Item #$($q.Id) ($("$($q.Estado)".ToLower())): $($q.Motivo)"); $f += @{ tipo = 'análise'; id = "#$($q.Id)" } }
    $ln = @(Get-LinhasLogPeriodo 'semana' | Where-Object { $_.Contains($Ip) })
    if ($ln.Count) { $l.Add("Aparece $($ln.Count) vez(es) no registro dos últimos 7 dias. As últimas:"); foreach ($x in @($ln | Select-Object -Last 3)) { $l.Add((Format-LinhaLogAgente $x $true)) } }
    else { $l.Add('Não aparece no registro do WebGuardian dos últimos 7 dias.') }
    try { $cx = Get-Cacheado 'conexoes' 8 { Get-ConexoesExternas }; $c = @($cx | Where-Object { $_ -and $_.pid -and "$($_.destinos)".Contains("${Ip}:") }); if ($c.Count) { $l.Add("Agora $(@($c | ForEach-Object { $_.nome }) -join ', ') está conectado a ele.") } } catch { }
    return New-RespostaAgente ($l -join "`n") $f 'ip' "ip:$Ip"
}

# ---------- Respostas por assunto ----------
function Get-RespostaIntencaoAgente([string]$Int, $Ent, [string]$Ref, [bool]$Detalhe) {
    $a = Get-Agente; $per = "$($Ent.periodo)"; $rot = Get-RotuloPeriodo $per
    switch ($Int) {
        'status' {
            $p = @($a.analises | Where-Object { $_.estado -eq 'pendente' }).Count
            $sug = @('O que aconteceu hoje?'); if ($p) { $sug = @('Tem decisão pendente?') + $sug }
            return New-RespostaAgente (Get-ResumoAgente) @() 'status' '' 'hoje' $sug
        }
        'saudacao' {
            $h = (Get-Date).Hour; $oi = if ($h -lt 12) { 'Bom dia!' } elseif ($h -lt 18) { 'Boa tarde!' } else { 'Boa noite!' }
            $r1 = (Get-ResumoAgente) -split "`n"
            return New-RespostaAgente "$oi $($r1[0]) Em que posso ajudar?" @() 'status' '' 'hoje' @('O que aconteceu hoje?', 'Tem decisão pendente?', 'O que você sabe fazer?')
        }
        'incidente' {
            $s = Get-SinaisInvasaoAgente
            $l = @($s.problemas); $ok = @($s.ok); $f = @($s.fontes)
            if (Test-Path $ArqRede) { $ok += 'a internet já está desconectada' }
            if ($l.Count) {
                $txt = "Vamos conferir juntos. Encontrei pontos que pedem atenção:`n$(@($l | ForEach-Object { "• $_" }) -join "`n")"
                if (-not (Test-Path $ArqRede)) { $txt += "`nSe acha que alguém está mexendo no PC agora, use Desconectar da internet no topo do painel: ninguém de fora continua conectado." }
            } else {
                $txt = "Calma, vamos conferir juntos. Não encontrei sinal de invasão desde ontem: $($ok -join ', ').`nSe o mouse mexer sozinho ou abrirem janelas que você não abriu, use Desconectar da internet no topo do painel e me chame de novo."
            }
            # Se necessário: ofereço a verificação do antivírus (o "sim" responde à oferta)
            $v = $script:Varredura
            if (-not ($v -and -not $v.Fim)) {
                $txt += "`nQuer que eu rode uma verificação rápida do antivírus agora? (Se quiser a completa, diga ""faz uma varredura completa"".)"
                return New-RespostaAgente $txt $f 'incidente' '' 'varrer_rapida' @('Sim', 'Faz uma varredura completa', 'Quais programas estão conectados?')
            }
            return New-RespostaAgente $txt $f 'incidente' '' '' @('Como está a verificação?', 'Quais programas estão conectados?', 'Preciso trocar alguma senha?')
        }
        { $_ -in 'varrer_rapida', 'varrer_completa' } {
            $tipo = 'rapida'; if ($Int -eq 'varrer_completa') { $tipo = 'completa' }
            $v = $script:Varredura
            if ($v -and -not $v.Fim) {
                $e = Get-EstadoVarredura
                return New-RespostaAgente "Já tem uma verificação $($v.Tipo) rodando ($($e.pct)%$(if ($e.estimado) { ', estimado' })). Quando ela terminar, eu confiro o resultado com o antivírus e faço a minha conferência." @() 'antivirus' '' '' @('Como está a verificação?')
            }
            $r = Start-Varredura $tipo
            Write-LogAgente 'INFO' "Verificacao $tipo iniciada a pedido do usuario na conversa"
            $txt = "$r`nQuando terminar, eu confiro com o próprio antivírus se ela foi até o fim e faço a minha conferência (entradas, programas conectados, acesso remoto, itens isolados). O resultado aparece aqui e em Agente IA."
            return New-RespostaAgente $txt @() 'antivirus' '' '' @('Como está a verificação?')
        }
        'senha' {
            $l = New-Object System.Collections.Generic.List[string]
            foreach ($i in @(Get-Quarentena | Where-Object { $_.Tipo -eq 'IP' -and $_.Motivo -match 'BEM-SUCEDIDO' -and $_.Estado -eq 'ISOLADO' })) { if ($i.Motivo -match 'como (\S+)') { $l.Add("A conta $($Matches[1]): alguém entrou nela pela rede vindo da internet ($($i.Alvo)).") } else { $l.Add("Um logon remoto vindo da internet ($($i.Alvo)).") } }
            foreach ($i in @(Get-Quarentena | Where-Object { $_.Tipo -in 'Proxy', 'Hosts', 'DNS' -and $_.Estado -eq 'ISOLADO' })) { $l.Add("Houve uma tentativa de desviar a sua internet ($($TiposAgente["$($i.Tipo)"])). Se não foi você, troque as senhas dos sites que usou desde $($i.Quando).") }
            foreach ($x in @($a.alertas | Where-Object { $_.msg -match '^\[Extensao nova\]' -and $_.quando -gt (Get-Date).AddDays(-7).ToString('yyyy-MM-dd') })) { $l.Add("Extensão nova: $($x.titulo). Se você não instalou, remova e troque as senhas dos sites que usou.") }
            $f = @(Get-Quarentena | Where-Object { $_.Tipo -eq 'IP' -and $_.Motivo -match 'BEM-SUCEDIDO' } | ForEach-Object { @{ tipo = 'análise'; id = "#$($_.Id)" } })
            if (-not $l.Count) { return New-RespostaAgente 'Pelo que o WebGuardian registrou, não. Ninguém entrou pela rede, não houve desvio de internet nem extensão nova suspeita. Trocar senhas de vez em quando continua sendo uma boa ideia.' @() 'senha' }
            return New-RespostaAgente "Sim, recomendo trocar, usando outro aparelho (celular, por exemplo):`n$(@($l | ForEach-Object { "• $_" }) -join "`n")" $f 'senha'
        }
        'entradas' {
            $lim = if ($Detalhe) { 40 } else { 12 }
            $todas = @(Get-LinhasLogPeriodo $per | Where-Object { $_ -match '\[Entrada\]' })
            if ($null -ne $Ent.hora) { $hh = '{0:D2}' -f $Ent.hora; $todas = @($todas | Where-Object { $_.Substring(11, 2) -eq $hh }); $rot = "$rot, entre ${hh}:00 e ${hh}:59," }
            if (-not $todas.Count) { return New-RespostaAgente "$rot o WebGuardian não registrou nenhuma entrada no Windows." @() 'entradas' '' '' @() $per }
            $l = @($todas | Select-Object -Last $lim | ForEach-Object { Format-LinhaLogAgente $_ ($per -eq 'semana') })
            $erradas = @($todas | Where-Object { $_ -match 'Senha errada' }).Count
            $txt = "Entradas no Windows ($($rot.TrimEnd(',').ToLower())):`n$($l -join "`n")"
            if ($todas.Count -gt $lim) { $txt += "`n(mostrei as últimas $lim de $($todas.Count); peça mais detalhes para ver mais)" }
            if ($erradas) { $txt += "`n$erradas delas com senha errada." }
            $sug = @(); if (-not $per -or $per -eq 'hoje') { $sug = @('E ontem?') }
            return New-RespostaAgente $txt @() 'entradas' '' '' $sug $per
        }
        'decisoes' {
            $p = @($a.analises | Where-Object { $_.estado -eq 'pendente' })
            if (-not $p.Count) { return New-RespostaAgente 'Nada esperando a sua decisão agora.' @() 'decisoes' }
            $l = @($p | ForEach-Object { "• #$($_.itemId) $($_.titulo) ($($_.alvo)): recomendo $(@{ apagar = 'apagar'; liberar = 'liberar'; manter = 'manter isolado' }[$_.recomendacao]), $($_.confianca)% de confiança." })
            $ref = ''; $of = ''; $txt = "Esperando você na aba Decisões:`n$($l -join "`n")"
            if ($p.Count -eq 1) { $ref = "item:$($p[0].itemId)"; $of = 'detalhe'; $txt += "`nQuer que eu explique esse item?" }
            return New-RespostaAgente $txt @($p | ForEach-Object { @{ tipo = 'análise'; id = "#$($_.itemId)" } }) 'decisoes' $ref $of @(if ($p.Count -eq 1) { 'Sim' })
        }
        'acoes' {
            $x = @($a.acoes)
            if ($per) { $ini = switch ($per) { 'ontem' { (Get-Date).AddDays(-1).ToString('yyyy-MM-dd') } 'semana' { (Get-Date).AddDays(-6).ToString('yyyy-MM-dd') } default { (Get-Date).ToString('yyyy-MM-dd') } }
                        $x = @($x | Where-Object { "$($_.quando)".Substring(0, 10) -ge $ini -and ($per -ne 'ontem' -or "$($_.quando)".Substring(0, 10) -eq $ini) }) }
            $x = @($x | Select-Object -Last $(if ($Detalhe) { 30 } else { 8 }))
            if (-not $x.Count) { return New-RespostaAgente $(if ($per) { "$rot eu não precisei agir sozinho." } else { 'Ainda não precisei agir sozinho.' }) @() 'acoes' '' '' @() $per }
            $ref = ''; if ($x.Count -eq 1) { $ref = "acao:$($x[0].id)" }
            return New-RespostaAgente "O que eu fiz sozinho:`n$(@($x | ForEach-Object { "• $("$($_.quando)".Substring(5, 11)) $($_.acao) ($($_.alvo)): $($_.motivo) [$($_.estado)]" }) -join "`n")`nAs que ainda estão ativas podem ser desfeitas em Agente IA > Ações automáticas." @($x | ForEach-Object { @{ tipo = 'ação'; id = $_.id } }) 'acoes' $ref '' @() $per
        }
        'hoje' {
            if ((-not $per -or $per -eq 'hoje') -and $null -eq $Ent.hora -and -not $Detalhe) {
                $r = @($a.relatorios | Where-Object { $_.data -eq (Get-Date -Format 'yyyy-MM-dd') }) | Select-Object -Last 1
                if (-not $r) { $r = New-RelatorioAgente }
                return New-RespostaAgente "$($r.resumo)`n$(@($r.destaques | ForEach-Object { "• $_" }) -join "`n")" @(@{ tipo = 'relatório'; id = $r.id }) 'hoje' '' 'detalhe' @('Mais detalhes', 'E ontem?') 'hoje'
            }
            $linhas = @(Get-LinhasLogPeriodo $per)
            if ($null -ne $Ent.hora) { $hh = '{0:D2}' -f $Ent.hora; $linhas = @($linhas | Where-Object { $_.Substring(11, 2) -eq $hh }); $rot = "$rot, entre ${hh}:00 e ${hh}:59," }
            if (-not $linhas.Count) { return New-RespostaAgente "$rot o WebGuardian não registrou nada." @() 'hoje' '' '' @() $per }
            $al = @($linhas | Where-Object { $_ -match '^\S+ \S+ \[(ALERTA|CRITICO|ISOLADO)\] ' -and $_ -notmatch '\[Agente\]' })
            $en = @($linhas | Where-Object { $_ -match '\[Entrada\]' }).Count
            $txt = "$rot o WebGuardian registrou $($linhas.Count) evento(s): $($al.Count) alerta(s) ou item(ns) isolado(s) e $en entrada(s) no Windows."
            $lim = if ($Detalhe) { 20 } else { 6 }
            if ($al.Count) { $txt += "`n" + (@($al | Select-Object -Last $lim | ForEach-Object { Format-LinhaLogAgente $_ ($per -eq 'semana') }) -join "`n") }
            if ($al.Count -gt $lim) { $txt += "`n(e mais $($al.Count - $lim) antes desses)" }
            $f = @(); if ($per -eq 'ontem') { $ro = @($a.relatorios | Where-Object { $_.data -eq (Get-Date).AddDays(-1).ToString('yyyy-MM-dd') }) | Select-Object -Last 1; if ($ro) { $f = @(@{ tipo = 'relatório'; id = $ro.id }) } }
            return New-RespostaAgente $txt $f 'hoje' '' '' @() $per
        }
        'ultimo_alerta' {
            $u = @($a.alertas) | Select-Object -Last 1
            if (-not $u) { return New-RespostaAgente 'Ainda não vi nenhum alerta do WebGuardian.' @() 'ultimo_alerta' }
            $r = Get-RespostaAlertaAgente "$($u.quando)" $(if ($Detalhe) { 'detalhe' } else { 'resumo' })
            if ($r.sugestoes.Count) { $r.resposta += "`nFoi você?" }
            return $r
        }
        'conexoes' {
            $cx = @(); try { $cx = Get-Cacheado 'conexoes' 8 { Get-ConexoesExternas }; $cx = @($cx | Where-Object { $_ -and $_.pid }) } catch { }
            if (-not $cx.Count) { return New-RespostaAgente 'Nenhum programa conectado à internet agora.' @() 'conexoes' }
            $s = @($cx | Where-Object { $_.suspeito })
            $lim = if ($Detalhe) { 40 } else { 8 }
            $l = @($cx | Select-Object -First $lim | ForEach-Object { "• $($_.nome)$(if ($_.suspeito) { ' (SUSPEITO)' }): $($_.destinos)" })
            $abre = "$($cx.Count) programa(s) conectado(s) à internet agora"; if ($s.Count) { $abre += ", $($s.Count) suspeito(s)" } else { $abre += ', nenhum suspeito' }
            $txt = "${abre}:`n$($l -join "`n")"; if ($cx.Count -gt $lim) { $txt += "`n(e mais $($cx.Count - $lim))" }
            $ref = ''; if ($s.Count -eq 1) { $ref = "programa:$("$($s[0].nome)".ToLower())" }
            return New-RespostaAgente $txt @() 'conexoes' $ref '' @(if ($cx.Count -gt $lim) { 'Mostra todos' })
        }
        'antivirus' {
            # Verificação em andamento ou que acabou de terminar: é o que a pessoa quer saber primeiro
            $e = $null; try { $e = Get-EstadoVarredura } catch { }
            if ($e) {
                $uc = $a.ultimaConferencia
                if ($e.ativo) { return New-RespostaAgente "Verificação $($e.tipo) em andamento: $($e.pct)%$(if ($e.estimado) { ' (estimado pelo tempo da última)' }), faltam cerca de $([Math]::Ceiling($e.restante / 60)) min. Quando terminar, eu confiro com o antivírus se ela foi até o fim." @() 'antivirus' }
                $txt = "Última verificação $($e.tipo): $($e.resultado)"
                if ($uc -and $uc.problemas -and @($uc.problemas).Count) { $txt += "`nMinha conferência: $(@($uc.problemas) -join ' ')" } elseif ($uc) { $txt += "`nMinha conferência: não vi sinal de invasão." }
                return New-RespostaAgente $txt @() 'antivirus'
            }
            $d = Get-Cacheado 'defender' 20 { Get-EstadoDefender }
            if ($d.outro -and $d.outro.ligado -and -not $d.ok) { return New-RespostaAgente "Quem protege o PC é o $($d.outro.nome)$(if (-not $d.outro.emDia) { ', mas a base dele está desatualizada' }). O Defender fica desligado quando outro antivírus está ligado, o que é normal." @() 'antivirus' }
            if ($d.ok) { return New-RespostaAgente "O Defender está ligado. Base de vírus atualizada em $($d.assinaturas); última verificação rápida: $(if ($d.ultimaRapida) { $d.ultimaRapida } else { 'nunca' })." @() 'antivirus' }
            return New-RespostaAgente 'O antivírus está DESLIGADO. Religue em Segurança do Windows > Proteção contra vírus e ameaças.' @() 'antivirus'
        }
        'bloqueios' {
            $ips = @(Get-Quarentena | Where-Object { $_.Tipo -eq 'IP' -and $_.Estado -eq 'ISOLADO' })
            if (-not $ips.Count) { return New-RespostaAgente 'Nenhum endereço bloqueado esperando decisão.' @() 'bloqueios' }
            $ref = ''; if ($ips.Count -eq 1) { $ref = "item:$($ips[0].Id)" }
            return New-RespostaAgente "Endereços bloqueados:`n$(@($ips | ForEach-Object { "• $($_.Alvo): $($_.Motivo)" }) -join "`n")" @($ips | ForEach-Object { @{ tipo = 'análise'; id = "#$($_.Id)" } }) 'bloqueios' $ref
        }
        'dispositivos' {
            $nomes = @{ Keyboard = 'Teclado'; DiskDrive = 'Pendrive ou HD'; WPD = 'Celular ou portátil'; Net = 'Placa de rede USB' }
            $d = @(Get-DispositivosVigiados)
            $l = @($d | ForEach-Object { "• $($nomes[$_.Classe]): $($_.Nome)" })
            $txt = if ($l.Count) { "Ligados agora:`n$($l -join "`n")" } else { 'Nenhum teclado, pendrive, celular ou placa de rede USB ligado agora.' }
            $lim = (Get-Date).AddDays(-7).ToString('yyyy-MM-dd')
            $u = @($a.alertas | Where-Object { "$($_.msg)" -match '^\[USB\]' -and "$($_.quando)" -ge $lim })
            $ref = ''
            if ($u.Count) { $x = $u[-1]; $txt += "`nÚltimo aviso de USB: $("$($x.quando)".Substring(8, 2))/$("$($x.quando)".Substring(5, 2)) às $("$($x.quando)".Substring(11, 5)), $($x.titulo). $($x.explicacao)"; $ref = "alerta:$($x.quando)" }
            $txt += "`nO mesmo teclado ligado em outra porta USB é reconhecido pelo modelo e não vira mais alerta crítico."
            return New-RespostaAgente $txt @() 'dispositivos' $ref '' @(if ($ref) { 'Fui eu'; 'Não fui eu' })
        }
        'rede' {
            if (Test-Path $ArqRede) {
                $x = @($a.acoes | Where-Object { $_.tipo -eq 'rede' -and $_.estado -eq 'ativa' }) | Select-Object -Last 1
                $porque = if ($x) { "Eu desconectei às $("$($x.quando)".Substring(11, 5)): $($x.motivo)" } else { 'Ela foi desconectada pelo painel (botão Desconectar da internet).' }
                return New-RespostaAgente "O PC está desconectado da internet de propósito. $porque`nQuando for seguro, reconecte pelo botão Reconectar no topo do painel (o Windows pede a sua confirmação)." @() 'rede'
            }
            return New-RespostaAgente 'O WebGuardian não desconectou a internet. Se ela caiu, confira o Wi-Fi ou o cabo e reinicie o roteador.' @() 'rede'
        }
        'controle' {
            $nm = @{ sugere = '"Só sugere"'; emergencia = '"Age em emergência"'; automatico = '"Automático"' }[$a.modo]
            $txt = "Estou no modo $nm$(if ($a.pausado) { ' e PAUSADO' }). Para mudar, use Agente IA > Autonomia; pausar e desligar regras pedem a confirmação do Windows, por isso não faço isso pela conversa."
            return New-RespostaAgente $txt @() 'controle'
        }
        'ajuda' { return New-RespostaAgente "Posso ajudar com: se está tudo bem, o que aconteceu hoje, ontem ou na semana (ou numa hora: ""o que houve às 14h?""), decisões pendentes, se você precisa trocar alguma senha, quem entrou no PC, programas conectados, um programa ou IP específico (""o anydesk está aberto?""), antivírus, rodar uma verificação (""faz uma varredura rápida"" ou ""completa""; no fim eu confiro com o antivírus e faço a minha conferência), IPs bloqueados, dispositivos USB, o que eu fiz sozinho e o que significa um termo (ex.: ""o que é proxy?"").`nEntendo erros de digitação e perguntas de seguimento (""e ontem?"", ""por quê?"", ""fui eu""). Eu funciono só neste PC, por regras, sem internet." @() 'ajuda' '' '' @('Está tudo bem?', 'O que aconteceu hoje?', 'Fui invadido?') }
    }
    return $null
}

function Invoke-ChatAgente([string]$Mensagem, [string]$Contexto, $Anterior = $null) {
    $a = Get-Agente
    $m = "$Mensagem"; if ($m.Length -gt 500) { $m = $m.Substring(0, 500) }
    $t = ConvertTo-TextoAgente $m
    $pal = @($t.Trim() -split ' ' | Where-Object { $_ })
    $curta = $pal.Count -le 5
    # O que veio da resposta anterior: só valores conhecidos
    $ant = @{ intencao = ''; ref = ''; oferta = ''; periodo = '' }
    if ($Anterior) {
        if ($IntencoesAgente.Contains("$($Anterior.intencao)") -or "$($Anterior.intencao)" -in 'item', 'alerta', 'programa', 'ip') { $ant.intencao = "$($Anterior.intencao)" }
        if ("$($Anterior.ref)" -match '^(item:\d{1,6}|alerta:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d|ip:\d{1,3}(\.\d{1,3}){3}|acao:x\d{1,6}|programa:[a-z0-9][\w\.\-]{0,59})$') { $ant.ref = "$($Anterior.ref)" }
        if ($IntencoesAgente.Contains("$($Anterior.oferta)")) { $ant.oferta = "$($Anterior.oferta)" }
        if ("$($Anterior.periodo)" -in 'hoje', 'ontem', 'semana') { $ant.periodo = "$($Anterior.periodo)" }
    }
    $ent = Get-EntidadesAgente $t $m
    $pts = Get-PontosAgente $t
    $top = Get-MelhorAgente $pts $true
    $conv = Get-MelhorAgente $pts $false
    # Item marcado no painel ("Perguntar ao agente"), item citado (#12) ou o que a conversa vinha falando
    $ctxRef = ''
    if ($Contexto) { $an = @($a.analises | Where-Object { $_.id -eq $Contexto }) | Select-Object -First 1; if ($an) { $ctxRef = "item:$($an.itemId)" } }
    $ref = ''
    if ($ent.item) { $ref = "item:$($ent.item)" } elseif ($ent.ip -and -not $ctxRef) { $ref = "ip:$($ent.ip)" } elseif ($ctxRef) { $ref = $ctxRef }
    elseif ($ant.ref -and ($ent.pronome -or $curta)) { $ref = $ant.ref }
    $detalhe = [bool]($pts['detalhe'] -ge 3)
    $prefixo = ''; if ($pts['saudacao'] -and $top.pontos -ge 2) { $h = (Get-Date).Hour; $prefixo = $(if ($h -lt 12) { 'Bom dia! ' } elseif ($h -lt 18) { 'Boa tarde! ' } else { 'Boa noite! ' }) }
    $sobreRef = {
        param($Modo)
        if ($ref -match '^item:(\d+)$') { return Get-RespostaItemAgente $Matches[1] $Modo }
        if ($ref -match '^alerta:(.+)$') { return Get-RespostaAlertaAgente $Matches[1] $Modo }
        if ($ref -match '^programa:(.+)$') { return Get-RespostaProgramaAgente $Matches[1] }
        if ($ref -match '^ip:(.+)$') { return Get-RespostaIpAgente $Matches[1] }
        if ($ref -match '^acao:(.+)$') { $x = @($a.acoes | Where-Object { $_.id -eq $Matches[1] }) | Select-Object -Last 1
            if ($x) { return New-RespostaAgente "Às $("$($x.quando)".Substring(11, 5)) eu fiz: $($x.acao) ($($x.alvo)). Motivo: $($x.motivo). Estado: $($x.estado)$(if ($x.estado -eq 'ativa' -and $x.reversivel) { '; dá para desfazer em Agente IA > Ações automáticas' })." @(@{ tipo = 'ação'; id = $x.id }) 'acoes' $ref } }
        return $null
    }

    # 1. "Sim"/"não" respondendo a uma oferta minha
    if ($curta -and $top.pontos -lt 3 -and $ant.oferta -and $conv.intencao -in 'sim', 'nao') {
        if ($conv.intencao -eq 'nao') { return New-RespostaAgente 'Tudo bem. Se precisar, é só perguntar.' }
        if ($ant.oferta -eq 'detalhe' -and $ant.ref) { $ref = $ant.ref; $r = & $sobreRef 'detalhe'; if ($r) { return $r } }
        if ($ant.oferta -eq 'detalhe' -and $ant.intencao) { $e2 = $ent.Clone(); if (-not $e2.periodo) { $e2.periodo = $ant.periodo }; $r = Get-RespostaIntencaoAgente $ant.intencao $e2 $ant.ref $true; if ($r) { return $r } }
        $r = Get-RespostaIntencaoAgente $ant.oferta $ent $ant.ref $false; if ($r) { return $r }
    }
    # 2. Termo do glossário ("o que é proxy?") ou programa conhecido ("o que é anydesk?")
    $alvoTermo = ''
    if ($ent.termo) { $alvoTermo = " $($ent.termo) " } elseif (-not $ref -and $t -match ' (explica|explique|me explica|e perigoso|e seguro) ') { $alvoTermo = $t }
    if ($alvoTermo) {
        foreach ($k in $GlossarioAgente.Keys) { if ($alvoTermo -match " ($k)") { return New-RespostaAgente $GlossarioAgente[$k] @() 'glossario' } }
        foreach ($k in $ProgramasAgente.Keys) { $mk = [regex]::Match($alvoTermo, " ($k)\b"); if ($mk.Success) { return Get-RespostaProgramaAgente $mk.Groups[1].Value } }
    }
    # 3. Reação ao assunto anterior ou ao item marcado: fui eu / não fui eu / liberar / apagar / por quê / detalhes
    $reacao = $null
    foreach ($k in 'nao_fui_eu', 'fui_eu', 'liberar', 'apagar', 'porque', 'detalhe') { if ($pts[$k] -ge 4 -and $pts[$k] -ge $top.pontos) { $reacao = $k; break } }
    if ($reacao) {
        if (-not $ref -and $reacao -in 'fui_eu', 'nao_fui_eu') {
            # Sem item na conversa: o aviso mais recente (das últimas 6 horas), do assunto citado se houver
            $lim = (Get-Date).AddHours(-6).ToString('yyyy-MM-dd HH:mm:ss')
            $cand = @($a.alertas | Where-Object { "$($_.quando)" -ge $lim -and $_.veredito -ne 'info' })
            if ($top.intencao -eq 'dispositivos') { $c2 = @($cand | Where-Object { "$($_.msg)" -match '^\[USB\]' }); if ($c2.Count) { $cand = $c2 } }
            elseif ($top.intencao -eq 'entradas') { $c2 = @($cand | Where-Object { "$($_.msg)" -match '\[Entrada\]|BEM-SUCEDIDO' }); if ($c2.Count) { $cand = $c2 } }
            if ($cand.Count) { $ref = "alerta:$($cand[-1].quando)" }
            else { $p = @($a.analises | Where-Object { $_.estado -eq 'pendente' }); if ($p.Count -eq 1) { $ref = "item:$($p[0].itemId)" } }
        }
        if (-not $ref -and $reacao -in 'liberar', 'apagar') { $p = @($a.analises | Where-Object { $_.estado -eq 'pendente' }); if ($p.Count -eq 1) { $ref = "item:$($p[0].itemId)" } }
        if ($ref) { $modo = $reacao; if ($reacao -eq 'detalhe') { $modo = 'detalhe' }; $r = & $sobreRef $modo; if ($r) { $r.resposta = $prefixo + $r.resposta; return $r } }
        if ($reacao -in 'detalhe', 'porque' -and $ant.intencao -and $IntencoesAgente.Contains($ant.intencao) -and $top.pontos -lt 3) {
            $e2 = $ent.Clone(); if (-not $e2.periodo) { $e2.periodo = $ant.periodo }
            $r = Get-RespostaIntencaoAgente $ant.intencao $e2 '' $true; if ($r) { return $r }
        }
        if ($top.pontos -lt 3) {
            $p = @($a.analises | Where-Object { $_.estado -eq 'pendente' })
            $txt = switch ($reacao) {
                { $_ -in 'liberar', 'apagar' } { if ($p.Count) { "Qual item? Diga o número (ex.: ""#$($p[0].itemId)"") ou use ""Perguntar ao agente"" no item em Decisões. Pendentes: $(@($p | ForEach-Object { "#$($_.itemId) $($_.titulo)" }) -join '; ')." } else { 'Não há nada isolado esperando decisão agora.' } }
                { $_ -in 'fui_eu', 'nao_fui_eu' } { 'Não achei nenhum aviso recente para ligar a isso. Diga do que se trata (ex.: "o teclado", "#3") ou pergunte "qual foi o último aviso?".' }
                default { 'Sobre o quê? Diga o número do item (ex.: "#3"), o nome do programa, ou use "Perguntar ao agente" no item em Decisões.' }
            }
            return New-RespostaAgente $txt @() '' '' '' @('Qual foi o último aviso?', 'Tem decisão pendente?')
        }
    }
    # 4. Mais de uma pergunta na mesma mensagem ("está tudo bem? e o antivírus?")
    $vistos = New-Object System.Collections.Generic.List[string]
    foreach ($cl in ($m -split '[\?\!\.;\r\n]+|\s+e\s+|\s+tamb[eé]m\s+|\s+al[eé]m disso\s+')) {
        if (-not "$cl".Trim()) { continue }
        $b = Get-MelhorAgente (Get-PontosAgente (ConvertTo-TextoAgente $cl)) $true
        if ($b.pontos -ge 3 -and -not $vistos.Contains($b.intencao)) { $vistos.Add($b.intencao) }
    }
    if ($vistos.Count -ge 2) {
        $partes = @($vistos | Select-Object -First 3 | ForEach-Object { Get-RespostaIntencaoAgente $_ $ent '' $detalhe } | Where-Object { $_ })
        if ($partes.Count -ge 2) {
            $u = $partes[-1]
            return @{ resposta = $prefixo + (@($partes | ForEach-Object { $_.resposta }) -join "`n`n"); fontes = @($partes | ForEach-Object { $_.fontes } | Where-Object { $_ })
                      sugestoes = @($u.sugestoes); anterior = $u.anterior }
        }
    }
    # 5. Pergunta sobre o item marcado/citado sem assunto novo ("me explica", "#3", "e esse?")
    if ($ref -and $top.pontos -lt 3 -and ($ctxRef -or $ent.item -or $ent.ip -or $ent.pronome -or $curta)) { $r = & $sobreRef 'resumo'; if ($r) { return $r } }
    # 6. Pergunta de seguimento ("e ontem?", "e às 14h?"): repete o assunto anterior com o que mudou
    if ($top.pontos -lt 3 -and $ant.intencao -and $IntencoesAgente.Contains($ant.intencao) -and ($ent.seguimento -or $curta) -and ($ent.periodo -or $null -ne $ent.hora -or $ent.seguimento)) {
        $e2 = $ent.Clone(); if (-not $e2.periodo) { $e2.periodo = $ant.periodo }
        $r = Get-RespostaIntencaoAgente $ant.intencao $e2 '' $detalhe; if ($r) { return $r }
    }
    # 7. Programa citado pelo nome ("o anydesk está aberto?", "o chrome tá conectado?")
    if ($top.pontos -lt 4 -or $top.intencao -eq 'conexoes') {
        $prog = Find-ProgramaAgente $t ($top.intencao -eq 'conexoes' -or $top.pontos -lt 2)
        if ($prog) { $r = Get-RespostaProgramaAgente $prog; $r.resposta = $prefixo + $r.resposta; return $r }
    }
    if ($ent.ip -and $top.pontos -lt 4) { $r = Get-RespostaIpAgente $ent.ip; $r.resposta = $prefixo + $r.resposta; return $r }
    # 8. O assunto principal da mensagem
    if ($top.pontos -ge 2) {
        $r = Get-RespostaIntencaoAgente $top.intencao $ent $ref $detalhe
        if ($r) { $r.resposta = $prefixo + $r.resposta; return $r }
    }
    # 9. Só conversa: oi, obrigado
    if ($conv.intencao -eq 'saudacao') { return Get-RespostaIntencaoAgente 'saudacao' $ent '' $false }
    if ($conv.intencao -eq 'agradece') { return New-RespostaAgente 'De nada! Se aparecer qualquer aviso, é só me perguntar.' }
    if ($ent.pronome -and $curta) { return Get-RespostaIntencaoAgente 'ultimo_alerta' $ent '' $detalhe }   # "o que é isso?" sem item na conversa: o último aviso
    if ($ent.termo) {
        return New-RespostaAgente "Ainda não sei explicar ""$($ent.termo)"". Sei explicar: isolar, liberar, apagar, assinatura digital, proxy, hosts, DNS, acesso remoto, força bruta, confiança, firewall, alarme falso, extensão e programas comuns (ex.: ""o que é anydesk?"")." @() 'glossario'
    }
    # 10. Não entendi: se algo chegou perto, pergunto se é isso
    if ($top.intencao) {
        return New-RespostaAgente "Não tenho certeza do que você quer saber. É sobre $($AssuntoIntencao[$top.intencao])?" @() '' '' $top.intencao @('Sim', $PerguntaIntencao[$top.intencao])
    }
    return New-RespostaAgente "Posso ajudar com: se está tudo bem, o que aconteceu hoje, decisões pendentes, se você precisa trocar alguma senha, quem entrou no PC, programas conectados, antivírus, IPs bloqueados, o que eu fiz sozinho e o que significa um termo (ex.: ""o que é proxy?""). Em Decisões, o botão ""Perguntar ao agente"" me pergunta sobre um item específico.`nEu funciono só neste PC, por regras, sem internet." @() '' '' '' @('Está tudo bem?', 'O que aconteceu hoje?', 'O que você sabe fazer?')
}

# ================================ PAINEL HTML ================================
function Format-Data($d) { if ($d) { try { return ([datetime]$d).ToString('dd/MM/yyyy HH:mm') } catch { } }; return '' }

$script:Cache = @{}
function Get-Cacheado([string]$Nome, [int]$Segundos, [scriptblock]$Bloco) {
    # Consultas do Windows (Defender, tarefas, conexões) levam 1-2 s cada; reaproveita por alguns segundos
    $c = $script:Cache[$Nome]
    if ($c -and ((Get-Date) - $c.Quando).TotalSeconds -lt $Segundos) { return , $c.Valor }
    $v = & $Bloco
    $script:Cache[$Nome] = @{ Quando = (Get-Date); Valor = $v }
    return , $v
}

function Get-EstadoPainel {
    $mon = Get-Cacheado 'monitor' 30 {
        $t = Get-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
        $rodando = ($ModoAtual -eq 'Monitorar') -or
                   (@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
                      Where-Object { $_.CommandLine -like '*Guardiao.ps1*-Monitorar*' }).Count -gt 0)
        $estado = 'NAO INSTALADO'; if ($t) { $estado = "$($t.State)" }
        @{ instalado = [bool]$t; rodando = [bool]$rodando; estado = $estado }
    }
    $def = Get-Cacheado 'defender' 20 { Get-EstadoDefender }
    $conexoes = Get-Cacheado 'conexoes' 8 { Get-ConexoesExternas }

    $log = @()
    if (Test-Path $ArqLog) {
        $n = 0
        $log = @(Get-Content $ArqLog -Tail 200 -Encoding UTF8 | ForEach-Object {
            if ($_ -match '^(\S+ \S+) \[(\w+)\] (.*)$') { $n++; [pscustomobject]@{ quando = $Matches[1]; nivel = $Matches[2]; msg = $Matches[3]; ordem = $n } }
        })
        # mais recente primeiro pela hora do evento (entradas lidas desde que o PC ligou chegam fora de ordem no arquivo)
        $log = @($log | Sort-Object @{ Expression = 'quando'; Descending = $true }, @{ Expression = 'ordem'; Descending = $true } |
                 ForEach-Object { @{ quando = $_.quando; nivel = $_.nivel; msg = $_.msg } })
    }

    $varr = Get-EstadoVarredura
    $scan = ''
    if ($varr -and $varr.ativo) {
        $resta = [Math]::Ceiling($varr.restante / 60)
        $scan = "Verificacao $($varr.tipo) do WebGuardian (base do $($varr.motor)): $($varr.pct)% - $($varr.feitos) de $($varr.total) arquivos"
        if ($varr.listando) { $scan = "Verificacao $($varr.tipo) do WebGuardian: listando arquivos ($($varr.total) ate agora)" } elseif ($resta) { $scan += " - faltam cerca de $resta min" }
    }

    return @{
        agora       = (Get-Date -Format 'dd/MM/yyyy HH:mm:ss')
        computador  = $env:COMPUTERNAME
        monitor     = $mon
        defender    = $def
        redeIsolada = (Test-Path $ArqRede)
        scan        = $scan
        varredura   = $varr
        vigia       = $(try { Get-Cacheado 'vigia' 4 { Get-EstadoVigiaPainel } } catch { $null })
        grafico     = $(try { Get-Cacheado 'grafico' 30 { Get-GraficoAlertas } } catch { @() })   # o cache já devolve a lista inteira
        compactadosSenha = @((Get-Cacheado 'protSumidos' 30 { try { Update-ProtegidosSumidos } catch { }; $true }) | Out-Null; Get-Protegidos | Select-Object -Last 20 | ForEach-Object { @{ id = [int]$_.id; arquivo = "$($_.arquivo)"; interno = "$($_.interno)"; estado = "$($_.estado)"; resultado = "$($_.resultado)"; quando = "$($_.quando)" } })
        conferindoSenha = [bool]$script:TarefaSenha
        winrar      = [bool](Get-Cacheado 'winrar' 60 { Get-WinRarConfiavel })
        downloads   = @(Get-DownloadsPainel)
        baseAtualizando = [bool]($script:AtualizacaoDef -and -not $script:AtualizacaoDef.Fim)
        sessao      = Get-InfoSessao
        versao      = $VersaoGuardiao
        varreduraAuto = $(if (Test-Path $ArqVarreduraAuto) { (Get-Content $ArqVarreduraAuto -Raw).Trim() } else { '' })
        novaVersao  = $script:VersaoNova
        confiaveis  = @(Get-Confiaveis | Where-Object { Get-ValidadeConfiavel $_ } | ForEach-Object { @{ caminho = "$($_.caminho)"; desde = "$($_.desde)"; ate = "$($_.ate)"; selo = "$($_.selo)"; motivo = "$($_.motivo)" } })
        autenticidade = $(if (-not $script:Autenticidade) { try { Update-Autenticidade } catch { } }
                          $a = $script:Autenticidade
                          if ($a) { @{ estado = $a.estado; versao = $a.versao; impressao = $a.impressao; fonte = $a.fonte; problemas = @($a.problemas | Select-Object -First 5) } })
        quarentena  = @($exc = @(Get-Excecoes | ForEach-Object { "$($_.caminho)" })
                        Get-Quarentena | Sort-Object { [int]$_.Id } -Descending | ForEach-Object {
                          # programa: o arquivo por trás do item; excecao: já está na lista de exceções
                          $pg = ''; try { $pg = Get-ExeDoItem $_ } catch { }
                          @{ id = $_.Id; tipo = "$($_.Tipo)"; alvo = "$($_.Alvo)"; motivo = "$($_.Motivo)"; quando = "$($_.Quando)"; estado = "$($_.Estado)"
                             programa = $pg; excecao = [bool]($pg -and $exc -contains $pg) } })
        excecoes    = @(Get-Excecoes | ForEach-Object { @{ caminho = "$($_.caminho)"; desde = "$($_.desde)"; motivo = "$($_.motivo)" } })
        programas   = @(try { Get-ProgramasPainel } catch { })
        log         = $log
        conexoes    = @($conexoes)
        agente      = $(try { Get-EstadoAgente } catch { $null })
    }
}

function Get-EstadoDefender {
    $def = @{ ok = $false; tempoReal = $false; antivirus = $false; assinaturas = ''; idadeAssinaturas = $null; ultimaRapida = ''; ultimaCompleta = ''; ameacas = @() }
    try {
        $st = Get-MpComputerStatus -ErrorAction Stop
        $def.tempoReal = [bool]$st.RealTimeProtectionEnabled
        $def.antivirus = [bool]$st.AntivirusEnabled
        $def.ok = $def.tempoReal -and $def.antivirus
        $def.assinaturas = Format-Data $st.AntivirusSignatureLastUpdated
        $def.idadeAssinaturas = [int]$st.AntivirusSignatureAge
        $def.ultimaRapida = Format-Data $st.QuickScanEndTime
        $def.ultimaCompleta = Format-Data $st.FullScanEndTime
        $def.versaoBase = "$($st.AntivirusSignatureVersion)"
        $def.horasBase = [Math]::Round(((Get-Date) - $st.AntivirusSignatureLastUpdated).TotalHours, 1)
        # Proteções extras do Defender (o usuário liga pelo painel, se quiser)
        try {
            $pf = Get-MpPreference -ErrorAction Stop
            $def.pua = [int]$pf.PUAProtection          # 0 desligado, 1 bloqueia, 2 só auditoria
            $def.nuvemNivel = [int]$pf.CloudBlockLevel # 0 padrão, 2 alto, 4 alto+, 6 tolerância zero
            $def.nuvem = [int]$pf.MAPSReporting        # 0 desligada, 1 básica, 2 avançada
        } catch { }
        $nomes = @{}
        Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $nomes["$($_.ThreatID)"] = $_.ThreatName }
        # "Limpar lista" no painel só esconde as detecções antigas daqui; o Defender mantém o histórico oficial dele
        $corte = [datetime]::MinValue
        if (Test-Path $ArqAmeacasOcultas) { try { $corte = [datetime]::ParseExact((Get-Content $ArqAmeacasOcultas -Raw).Trim(), 'yyyy-MM-dd HH:mm:ss', $null) } catch { } }
        $def.ameacas = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt $corte } |
                         Sort-Object InitialDetectionTime -Descending | Select-Object -First 20 | ForEach-Object {
            @{ quando = Format-Data $_.InitialDetectionTime; nome = "$($nomes["$($_.ThreatID)"])"; arquivos = (@($_.Resources) -join ', '); resolvido = [bool]$_.ActionSuccess }
        })
    } catch { }
    # Outro antivírus registrado no Windows (Avast, AVG, Norton...): com ele ligado, o Defender desligado é normal
    try { $o = Get-OutroAntivirus; if ($o) { $def.outro = @{ nome = $o.Nome; ligado = [bool]$o.Ligado; emDia = [bool]$o.EmDia } } } catch { }
    return $def
}

function Get-ConexoesExternas {
    $conexoes = @()
    try {
        $conexoes = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
            Where-Object { -not (Test-IpPrivado $_.RemoteAddress) } |
            Group-Object OwningProcess | ForEach-Object {
                $pr = Get-Process -Id ([int]$_.Name) -ErrorAction SilentlyContinue
                $cam = ''; if ($pr) { $cam = "$($pr.Path)" }
                @{ pid = [int]$_.Name; nome = "$($pr.ProcessName)"; caminho = $cam; qtd = $_.Count
                   destinos = (@($_.Group | Select-Object -First 3 | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" }) -join ', ')
                   suspeito = (Test-Suspeito $cam) }
            } | Sort-Object { -[int]$_.suspeito }, { $_.nome })
    } catch { }
    return , $conexoes
}

function Send-Resposta($Ctx, [int]$Codigo, [string]$Tipo, [string]$Corpo) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Corpo)
    $Ctx.Response.StatusCode = $Codigo
    $Ctx.Response.ContentType = $Tipo
    $Ctx.Response.Headers.Add('Cache-Control', 'no-store')
    $Ctx.Response.Headers.Add('X-Content-Type-Options', 'nosniff')
    $Ctx.Response.ContentLength64 = $bytes.Length
    $Ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $Ctx.Response.OutputStream.Close()
}

$script:Ouvinte = $null; $script:Token = $null; $script:Porta = 0
$script:HtmlPainel = $null; $script:UrlPainel = $null; $script:PedidoAtual = $null
$PastaUsuario  = Join-Path $env:LOCALAPPDATA 'Guardiao'
$ArqGatilho    = Join-Path $PastaUsuario 'abrir-painel'   # atalho antigo
$ArqGatilhoApp = Join-Path $PastaUsuario 'abrir-app'      # WebGuardian.exe pedindo um link de entrada
$ArqUrlApp     = Join-Path $PastaUsuario 'app.url'        # resposta: link com código de uso único
$script:CodigosApp = @{}                                   # código -> validade (60 s, usa uma vez)

function Test-PainelAtivo([int]$Timeout = 5, [switch]$AceitarOcupado) {
    # Já existe painel no ar (normalmente dentro do monitor)? Devolve a URL.
    # Atenção: ao ligar, o monitor leva ~15 s preparando o painel e não responde nesse meio-tempo.
    # Demora NÃO é sinal de painel morto: só apaga o registro se a porta recusar a conexão.
    if (-not (Test-Path $ArqPainel)) { return $null }
    $ativo = $null
    try { $ativo = Get-Content $ArqPainel -Raw | ConvertFrom-Json } catch { return $null }
    $url = "http://127.0.0.1:$($ativo.porta)/?t=$($ativo.token)"
    # 1) Alguém escuta na porta? (o Windows aceita a conexão mesmo com o monitor ocupado)
    if (-not (Test-PortaAberta ([int]$ativo.porta))) {
        Remove-Item $ArqPainel -ErrorAction SilentlyContinue   # ninguém escutando: registro velho
        return $null
    }
    # 2) Responde? Se só estiver ocupado, não é motivo para desistir dele
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$($ativo.porta)/ping" -Headers @{ 'X-Token' = $ativo.token } -TimeoutSec $Timeout | Out-Null
        return $url
    } catch {
        if ($AceitarOcupado) { return $url }   # está no ar, só ocupado: o navegador espera
        return $null
    }
}

function Test-PortaAberta([int]$Porta) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect('127.0.0.1', $Porta, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(3000)) { return $false }
        $c.EndConnect($ar); return $true
    } catch { return $false } finally { $c.Close() }
}

function Wait-PainelAtivo([int]$Segundos = 90) {
    # Espera o monitor recém-iniciado responder (mostra o progresso na janela)
    $fim = (Get-Date).AddSeconds($Segundos)
    while ((Get-Date) -lt $fim) {
        $u = Test-PainelAtivo -Timeout 5
        if ($u) { Write-Host ''; return $u }
        Write-Host '.' -NoNewline
        Start-Sleep 2
    }
    Write-Host ''
    return $null
}

function New-ServidorPainel {
    $arqHtml = Join-Path $DirScript 'painel.html'
    if (-not (Test-Path $arqHtml)) { Write-Log 'INFO' "painel.html nao encontrado em $DirScript"; return $false }
    $script:Token = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
    for ($tentativa = 0; $tentativa -lt 10; $tentativa++) {
        $porta = Get-Random -Minimum 49200 -Maximum 49900
        $o = New-Object System.Net.HttpListener
        $o.Prefixes.Add("http://127.0.0.1:$porta/")
        try { $o.Start(); $script:Ouvinte = $o; $script:Porta = $porta; break } catch { }
    }
    if (-not $script:Ouvinte) { Write-Log 'INFO' 'Nao consegui abrir porta para o painel'; return $false }
    $script:HtmlPainel = (Get-Content $arqHtml -Raw -Encoding UTF8).Replace('__TOKEN__', $script:Token)
    $script:UrlPainel = "http://127.0.0.1:$($script:Porta)/?t=$($script:Token)"
    @{ porta = $script:Porta; token = $script:Token } | ConvertTo-Json | Set-Content $ArqPainel -Encoding UTF8
    return $true
}

function Invoke-PedidoPainel($ctx) {
    $req = $ctx.Request
    try {
        # Proteções: só aceita o próprio endereço (evita DNS rebinding) e exige o token
        if ($req.Headers['Host'] -ne "127.0.0.1:$($script:Porta)") { Send-Resposta $ctx 403 'text/plain' 'Proibido'; return }
        $caminho = $req.Url.AbsolutePath
        if ($caminho -eq '/entrar') {
            # Link do app: troca o código de uso único por um cookie de sessão (a chave não vai para o histórico)
            $cod = "$($req.QueryString['c'])"
            $val = $script:CodigosApp[$cod]
            if ($cod -and $val -and (Get-Date) -lt $val) {
                $script:CodigosApp.Remove($cod)
                $ctx.Response.StatusCode = 302
                $ctx.Response.Headers.Add('Set-Cookie', "gsess=$($script:Token); Path=/; HttpOnly; SameSite=Strict")
                # Com algo esperando decisão, o app já abre na aba Decisões
                $destinoApp = '/'; if (@(Get-Quarentena | Where-Object Estado -eq 'ISOLADO').Count) { $destinoApp = '/#decisoes' }
                $ctx.Response.Headers.Add('Location', $destinoApp)
                $ctx.Response.Headers.Add('Cache-Control', 'no-store')
                $ctx.Response.Close(); return
            }
            Send-Resposta $ctx 403 'text/html; charset=utf-8' '<!doctype html><meta charset="utf-8"><title>WebGuardian</title><body style="font:15px Segoe UI;background:#08090a;color:#d0d6e0;padding:40px">Este link de entrada já foi usado ou expirou. Feche esta janela e abra o WebGuardian de novo.</body>'
            return
        }
        if ($caminho -eq '/') {
            $cookie = $req.Cookies['gsess']
            $okCookie = $cookie -and $cookie.Value -eq $script:Token
            if ($req.QueryString['t'] -ne $script:Token -and -not $okCookie) {
                Send-Resposta $ctx 403 'text/html; charset=utf-8' '<!doctype html><meta charset="utf-8"><title>WebGuardian</title><body style="font:15px Segoe UI;background:#08090a;color:#d0d6e0;padding:40px">Sessão encerrada. Feche esta janela e abra o WebGuardian de novo.</body>'
                return
            }
            Send-Resposta $ctx 200 'text/html; charset=utf-8' $script:HtmlPainel; return
        }
        if ($req.Headers['X-Token'] -ne $script:Token) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; return }
        if ($caminho -eq '/ping') { Send-Resposta $ctx 200 'text/plain' 'ok'; return }
        if ($caminho -eq '/api/estado' -and $req.HttpMethod -eq 'GET') {
            Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -InputObject (Get-EstadoPainel) -Depth 6 -Compress); return
        }
        if ($caminho -eq '/api/acao' -and $req.HttpMethod -eq 'POST') {
            # Pedido de ação é sempre pequeno: recusa corpo grande (evita travar o monitor)
            if ($req.ContentLength64 -lt 0 -or $req.ContentLength64 -gt 4096) { Send-Resposta $ctx 413 'text/plain' 'Pedido grande demais'; return }
            $leitor = New-Object IO.StreamReader($req.InputStream, [Text.Encoding]::UTF8)
            $corpo = $leitor.ReadToEnd() | ConvertFrom-Json
            $id = "$($corpo.id)"; $acaoPedida = "$($corpo.acao)"; $valor = $corpo.valor
            # Ações sensíveis só acontecem depois da confirmação na janela do Windows aberta pelo monitor
            $textoConf = Get-TextoConfirmacao $acaoPedida $id $valor
            if ($textoConf) {
                $conf = Confirm-AcaoSensivel 'Confirme no WebGuardian' $textoConf "painel: $acaoPedida"
                if ($conf -eq 'pausa') {
                    $falta = [math]::Max(1, [math]::Ceiling(($script:ConfPausaAte - (Get-Date)).TotalSeconds))
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -InputObject @{ mensagem = "Aguarde $falta s: houve pedidos seguidos sem confirmacao. Depois tente de novo." } -Compress); return
                }
                if ($conf -ne 'sim') {
                    Write-Log 'ALERTA' "Acao '$acaoPedida' ($id) pedida pelo painel NAO confirmada na janela do Windows"
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -InputObject @{ mensagem = 'Cancelado: a acao nao foi confirmada na janela do Windows.' } -Compress); return
                }
            }
            $msg = switch ($acaoPedida) {
                'exportar'        { Export-Relatorio }
                'removerConfiavel' { $n = 0; if ([int]::TryParse($id, [ref]$n)) { Remove-Confiavel $n } else { 'Item invalido.' } }
                'excecao'          { Invoke-ExcecaoItem $id }
                'removerExcecao'   { $n = 0; if ([int]::TryParse($id, [ref]$n)) { Remove-Excecao $n } else { 'Item invalido.' } }
                'removerPrograma'  { $n = 0; if ([int]::TryParse($id, [ref]$n)) { Remove-Programa $n } else { 'Item invalido.' } }
                'liberar'         { Invoke-AcaoItem 'liberar' $id }
                'apagar'          { Invoke-AcaoItem 'apagar' $id }
                'isolarRede'      { Invoke-IsolarRede }
                'restaurarRede'   { Invoke-RestaurarRede }
                'scanRapido'      { Start-Varredura 'rapida' }
                'scanCompleto'    { Start-Varredura 'completa' }
                'senhaCompactado' { $n = 0; if ([int]::TryParse($id, [ref]$n)) { Start-ConferirComSenha $n } else { 'Item invalido.' } }
                'vigiaResposta'   { $n = 0; if ([int]::TryParse($id, [ref]$n)) { $m = Add-RespostaVigia $n "$valor"; $script:Cache.Remove('vigia'); $m } else { 'Item invalido.' } }
                'esquecerCompactado' { $n = 0; if ([int]::TryParse($id, [ref]$n)) { $l2 = @(Get-Protegidos | Where-Object { [int]$_.id -ne $n }); Save-Protegidos $l2; 'Tirado da lista.' } else { 'Item invalido.' } }
                'atualizarDef'    { Start-AtualizacaoDefender 'pedido no painel' }
                'limparDownloads' { Clear-DownloadsVerificados }
                'limparAmeacas'   { (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | Set-Content $ArqAmeacasOcultas -Encoding ASCII
                                    $script:Cache.Remove('defender')
                                    Write-Log 'INFO' 'Lista de ameacas detectadas limpa no painel (o historico do Defender foi mantido)'
                                    'Lista de ameacas limpa. O historico oficial continua em Seguranca do Windows > Historico de protecao.' }
                'pua'             { # bloqueio de aplicativos potencialmente indesejados (adware em instaladores)
                                    try {
                                        if ($id -eq 'ligar') { Set-MpPreference -PUAProtection Enabled -ErrorAction Stop; Write-Log 'INFO' 'Bloqueio de apps indesejados (PUA) LIGADO pelo usuario'; 'Bloqueio de aplicativos indesejados ligado.' }
                                        else { Set-MpPreference -PUAProtection AuditMode -ErrorAction Stop; Write-Log 'INFO' 'Bloqueio de apps indesejados (PUA) voltou ao modo auditoria pelo usuario'; 'Bloqueio de aplicativos indesejados voltou ao modo so auditoria.' }
                                    } catch { "Erro: o Windows nao permitiu a mudanca ($($_.Exception.Message))" }
                                    $script:Cache.Remove('defender') }
                'nuvem'           { # nível de bloqueio na nuvem da Microsoft
                                    try {
                                        if ($id -eq 'alto') { Set-MpPreference -CloudBlockLevel High -ErrorAction Stop; Write-Log 'INFO' 'Bloqueio na nuvem do Defender em nivel ALTO pelo usuario'; 'Bloqueio na nuvem em nivel alto.' }
                                        else { Set-MpPreference -CloudBlockLevel Default -ErrorAction Stop; Write-Log 'INFO' 'Bloqueio na nuvem do Defender voltou ao padrao pelo usuario'; 'Bloqueio na nuvem voltou ao padrao.' }
                                    } catch { "Erro: o Windows nao permitiu a mudanca ($($_.Exception.Message))" }
                                    $script:Cache.Remove('defender') }
                'scanOffline'     { Write-Log 'INFO' 'Verificacao OFFLINE solicitada - reiniciando'; Start-MpWDOScan; 'O computador vai reiniciar para a verificacao offline.' }
                'iniciarMonitor'  { Start-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue; 'Monitor iniciado.' }
                'limparHistorico' { $Q = @(Get-Quarentena | Where-Object Estado -eq 'ISOLADO'); Save-Quarentena $Q; 'Historico limpo (itens pendentes mantidos).' }
                { $_ -like 'agente*' } { Invoke-AcaoAgente $acaoPedida $id $valor }
                default           { 'Acao desconhecida.' }
            }
            Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -InputObject @{ mensagem = "$msg" } -Compress); return
        }
        if ($caminho -eq '/api/agente/chat' -and $req.HttpMethod -eq 'POST') {
            if ($req.ContentLength64 -lt 0 -or $req.ContentLength64 -gt 4096) { Send-Resposta $ctx 413 'text/plain' 'Pedido grande demais'; return }
            $leitor = New-Object IO.StreamReader($req.InputStream, [Text.Encoding]::UTF8)
            $corpo = $leitor.ReadToEnd() | ConvertFrom-Json
            $r = Invoke-ChatAgente "$($corpo.mensagem)" "$($corpo.contexto)" $corpo.anterior
            Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -InputObject $r -Depth 4 -Compress); return
        }
        Send-Resposta $ctx 404 'text/plain' 'Nao encontrado'
    } catch {
        try { Send-Resposta $ctx 500 'application/json; charset=utf-8' (ConvertTo-Json -InputObject @{ mensagem = "Erro: $_" } -Compress) } catch { }
    }
}

function Step-Painel {
    # Atende os pedidos do navegador que chegaram (não bloqueia). Usado dentro do monitor.
    if (-not $script:Ouvinte) { return }
    if (-not $script:PedidoAtual) { $script:PedidoAtual = $script:Ouvinte.BeginGetContext($null, $null) }
    while ($script:PedidoAtual.IsCompleted) {
        try { Invoke-PedidoPainel ($script:Ouvinte.EndGetContext($script:PedidoAtual)) } catch { }
        $script:PedidoAtual = $script:Ouvinte.BeginGetContext($null, $null)
    }
}

function Test-GatilhoPainel {
    # O atalho da Área de Trabalho cria este arquivo; o monitor abre o painel e apaga o arquivo
    if (Test-Path $ArqGatilho) {
        Remove-Item $ArqGatilho -Force -ErrorAction SilentlyContinue
        Open-Painel
    }
    # O app WebGuardian.exe pediu um link: responde com um código de uso único (60 s)
    if ((Test-Path $ArqGatilhoApp) -and $script:UrlPainel) {
        Remove-Item $ArqGatilhoApp -Force -ErrorAction SilentlyContinue
        foreach ($k in @($script:CodigosApp.Keys)) { if ($script:CodigosApp[$k] -lt (Get-Date)) { $script:CodigosApp.Remove($k) } }
        $cod = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
        $script:CodigosApp[$cod] = (Get-Date).AddSeconds(60)
        $tmp = "$ArqUrlApp.tmp"
        [IO.File]::WriteAllText($tmp, "http://127.0.0.1:$($script:Porta)/entrar?c=$cod")
        Move-Item $tmp $ArqUrlApp -Force
    }
}

function Build-App([string]$Origem) {
    # O WebGuardian.exe não vem pronto no repositório: é compilado neste PC a partir de app\GuardiaoApp.cs
    # (usa o compilador C# que já vem no Windows; nada é baixado).
    $exe = Join-Path $Origem 'WebGuardian.exe'
    if (Test-ControleInteligente) {
        Write-Host 'Controle Inteligente de Aplicativos ligado: o painel abre pelo navegador (o app compilado aqui seria bloqueado; nada foi desligado).' -ForegroundColor Cyan
        return $false
    }
    if (Test-Path $exe) { return $true }
    $comp = Join-Path $Origem 'app\compilar.ps1'
    if (-not (Test-Path $comp)) { return $false }
    Write-Host 'Compilando o app WebGuardian.exe neste computador...'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $comp | Out-Host
    if (Test-Path $exe) { return $true }
    Write-Host 'Nao foi possivel compilar o app. O painel continua funcionando pelo navegador.' -ForegroundColor Yellow
    return $false
}

function Unblock-Origem([string]$Origem) {
    # Arquivos baixados da internet (ZIP do GitHub) vêm marcados como bloqueados pelo Windows
    Get-ChildItem -LiteralPath $Origem -Recurse -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue
}

function Confirm-OrigemOficial([string]$Origem, [string]$Acao) {
    # Antes de instalar/atualizar: a pasta baixada é a versão oficial, sem nenhum arquivo alterado?
    $v = Test-Autenticidade (Join-Path $Origem 'ASSINATURA') $Origem
    if ($v.estado -eq 'oficial') {
        Write-Host "Versao oficial verificada: $($v.versao), assinatura $($v.impressao) ($($v.conferidos) arquivos conferidos)" -ForegroundColor Green
        return $true
    }
    Write-Host ''
    Write-Host '!!! ATENCAO: ESTA COPIA DO WEBGUARDIAN NAO E A VERSAO OFICIAL OU FOI ALTERADA !!!' -ForegroundColor Red
    foreach ($p in @($v.problemas | Select-Object -First 12)) { Write-Host "  - $p" -ForegroundColor Red }
    Write-Host "Baixe a versao oficial somente em $FonteOficial" -ForegroundColor Yellow
    Write-Log 'ALERTA' "Tentativa de $Acao uma copia NAO oficial do WebGuardian ($($v.estado)): $(@($v.problemas) -join '; ')"
    $resp = $null
    try { $resp = Read-Host "Para $Acao mesmo assim (NAO recomendado), digite CONTINUAR. Para cancelar, so aperte Enter" } catch { }
    if ($resp -ceq 'CONTINUAR') { Write-Log 'ALERTA' "Copia nao oficial aceita pelo usuario para $Acao"; return $true }
    return $false
}

function Copy-AssinaturaInstalada([string]$Origem) {
    # A assinatura vai junto para C:\ProgramData\Guardiao\assinatura: o monitor confere os arquivos instalados
    $dest = Join-Path $Pasta 'assinatura'
    Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction SilentlyContinue
    $orig = Join-Path $Origem 'ASSINATURA'
    if (Test-Path -LiteralPath (Join-Path $orig 'manifesto.json')) {
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        Copy-Item -LiteralPath (Join-Path $orig 'manifesto.json'), (Join-Path $orig 'manifesto.sig') -Destination $dest -Force -ErrorAction SilentlyContinue
        # Vigia (2.2.0): o manifesto dele vai junto, para o monitor conferir o Vigia instalado
        if (Test-Path -LiteralPath (Join-Path $orig 'vigia.json')) { Copy-Item -LiteralPath (Join-Path $orig 'vigia.json'), (Join-Path $orig 'vigia.sig') -Destination $dest -Force -ErrorAction SilentlyContinue }
    }
}

# ===================== O VIGIA FAZ PARTE DO WEBGUARDIAN (2.2.0) =====================
# O Vigia vem no mesmo pacote, assinado com a mesma chave num manifesto à parte (ASSINATURA\vigia.json).
# Instalar, atualizar e desinstalar o WebGuardian faz o mesmo com o Vigia. O monitor também vigia o Vigia:
# se ele sumir, parar ou for alterado, reinstala a cópia assinada guardada em C:\ProgramData\Guardiao\vigia.
$NucleoVigia   = @('vigia/Vigia.ps1', 'vigia/PAUSAR VIGIA.bat', 'vigia/LIMPAR BLOQUEIOS DO VIGIA.bat')
$PastaVigiaIns = Join-Path $env:ProgramData 'GuardiaoVigia'
$NomeTarefaVigia = 'WebGuardian Vigia'
$ArqPedidoVigia = Join-Path (Join-Path $env:LOCALAPPDATA 'Guardiao') 'vigia-pedido'
$script:VigiaReinstalacoes = New-Object System.Collections.ArrayList
$script:VigiaParadoVezes = 0
$script:ProxTesteVigia = (Get-Date).AddMinutes(3)
$script:AvisouVigiaPacote = $false
$script:ProxPedidoVigia = [datetime]::MinValue

function Test-VigiaInstalado {
    # O Vigia instalado é a cópia oficial desta versão? @{ estado = 'ok'|'sumiu'|'alterado'|'sem-pacote'|'pacote-alterado'; detalhe }
    $pac = Join-Path $Pasta 'vigia\Vigia.ps1'
    if (-not (Test-Path -LiteralPath $pac) -or -not (Test-Path -LiteralPath (Join-Path $Pasta 'assinatura\vigia.json'))) { return @{ estado = 'sem-pacote'; detalhe = 'este WebGuardian nao tem o Vigia no pacote' } }
    $m = @{}; foreach ($n in $NucleoVigia) { $m[$n] = Join-Path $Pasta ($n -replace '/', '\') }
    $vp = Test-Autenticidade (Join-Path $Pasta 'assinatura') $Pasta $m 'vigia'
    if ($vp.estado -ne 'oficial') { return @{ estado = 'pacote-alterado'; detalhe = "a copia do Vigia guardada pelo WebGuardian nao confere com a assinatura ($(@($vp.problemas) -join '; '))" } }
    $ins = Join-Path $PastaVigiaIns 'Vigia.ps1'
    if (-not (Test-Path -LiteralPath $ins) -or -not (Get-ScheduledTask -TaskName $NomeTarefaVigia -ErrorAction SilentlyContinue)) { return @{ estado = 'sumiu'; detalhe = 'o Vigia nao esta instalado (pasta ou tarefa faltando)' } }
    $vi = Test-Autenticidade (Join-Path $Pasta 'assinatura') '' @{ 'vigia/Vigia.ps1' = $ins } 'vigia'
    if ($vi.estado -ne 'oficial') { return @{ estado = 'alterado'; detalhe = "o Vigia instalado NAO e a copia oficial desta versao ($(@($vi.problemas) -join '; '))" } }
    return @{ estado = 'ok'; detalhe = "Vigia oficial $($vi.versao)" }
}

function Install-VigiaJunto([string]$Origem, [string]$Motivo) {
    # Instala/atualiza o Vigia a partir de um pacote OFICIAL da MESMA versão do WebGuardian. Devolve uma mensagem.
    if ($Origem -and $Origem -ne $Pasta) {
        if (-not (Test-Path -LiteralPath (Join-Path $Origem 'vigia\Vigia.ps1'))) { return 'sem Vigia no pacote' }
        $m = @{}; foreach ($n in $NucleoVigia) { $m[$n] = Join-Path $Origem ($n -replace '/', '\') }
        $v = Test-Autenticidade (Join-Path $Origem 'ASSINATURA') $Origem $m 'vigia'
        if ($v.estado -ne 'oficial') { Write-Log 'ALERTA' "Vigia NAO instalado ($Motivo): o pacote em $Origem nao e o oficial ($($v.estado): $(@($v.problemas) -join '; '))"; return 'pacote do Vigia nao oficial' }
        if ($v.versao -ne $VersaoGuardiao) { Write-Log 'ALERTA' "Vigia NAO instalado ($Motivo): o pacote e da versao $($v.versao) e o WebGuardian e $VersaoGuardiao (eles andam juntos)"; return 'versao diferente' }
        New-Item -ItemType Directory -Force -Path (Join-Path $Pasta 'vigia'), (Join-Path $Pasta 'assinatura') | Out-Null
        foreach ($n in $NucleoVigia) { Copy-Item -LiteralPath $m[$n] -Destination (Join-Path $Pasta ($n -replace '/', '\')) -Force }
        Copy-Item -LiteralPath (Join-Path $Origem 'ASSINATURA\vigia.json'), (Join-Path $Origem 'ASSINATURA\vigia.sig') -Destination (Join-Path $Pasta 'assinatura') -Force
    }
    $t = Test-VigiaInstalado
    if ($t.estado -in 'sem-pacote', 'pacote-alterado') { Write-Log 'ALERTA' "Vigia NAO instalado ($Motivo): $($t.detalhe)"; return $t.detalhe }
    $exe = Join-Path $Pasta 'vigia\Vigia.ps1'
    try {
        $p = Start-Process powershell.exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "`"$exe`"", '-Instalar', '-Silencioso') -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop
    } catch { Write-Log 'ALERTA' "Vigia NAO instalado ($Motivo): $_"; return "erro: $_" }
    $t = Test-VigiaInstalado
    if ($t.estado -eq 'ok') { Write-Log 'INFO' "Vigia $VersaoGuardiao instalado junto com o WebGuardian ($Motivo)"; return 'ok' }
    Write-Log 'ALERTA' "Vigia: a instalacao ($Motivo) terminou, mas $($t.detalhe)"
    return $t.detalhe
}

function Step-PedidoVigia {
    # O ATUALIZAR WEBGUARDIAN.bat deixa também este pedido: vindo de uma versão antiga, a cópia da atualização
    # não trazia o Vigia. O monitor NOVO confere a assinatura e a versão do pacote e instala o Vigia junto.
    if (-not (Test-Path $ArqPedidoVigia)) { return }
    if ((Get-Date) -lt $script:ProxPedidoVigia) { return }
    $script:ProxPedidoVigia = (Get-Date).AddSeconds(30)
    $idade = ((Get-Date) - (Get-Item $ArqPedidoVigia).LastWriteTime).TotalMinutes
    $origem = ''; try { $origem = ([IO.File]::ReadAllText($ArqPedidoVigia, [Text.Encoding]::UTF8)).Trim().Trim('"').TrimEnd('\') } catch { }
    if (-not $origem -or -not (Test-Path -LiteralPath (Join-Path $origem 'vigia\Vigia.ps1'))) { Remove-Item $ArqPedidoVigia -Force -ErrorAction SilentlyContinue; return }
    $m = @{}; foreach ($n in $NucleoVigia) { $m[$n] = Join-Path $origem ($n -replace '/', '\') }
    $v = Test-Autenticidade (Join-Path $origem 'ASSINATURA') $origem $m 'vigia'
    if ($v.estado -eq 'oficial' -and $v.versao -ne $VersaoGuardiao) {
        # O pedido chega antes de o WebGuardian novo subir: espera o monitor da MESMA versão (até 30 min)
        if ($idade -gt 30) { Remove-Item $ArqPedidoVigia -Force -ErrorAction SilentlyContinue }
        return
    }
    Remove-Item $ArqPedidoVigia -Force -ErrorAction SilentlyContinue
    if ($v.estado -ne 'oficial') { Write-Log 'ALERTA' "Pedido de atualizacao do Vigia recusado: o pacote em $origem nao e o oficial ($($v.estado))"; return }
    # Já está a cópia oficial desta versão: nada a fazer (o pedido vem a cada Atualizar)
    if ((Test-VigiaInstalado).estado -eq 'ok' -and ((Get-HashWG (Join-Path $origem 'vigia\Vigia.ps1')) -eq (Get-HashWG (Join-Path $Pasta 'vigia\Vigia.ps1')))) { return }
    [void](Install-VigiaJunto $origem 'pedido do Atualizar')
}

function Read-JsonVigia([string]$Nome) {
    $a = Join-Path $PastaVigiaIns $Nome
    if (-not (Test-Path -LiteralPath $a)) { return $null }
    try { $j = [IO.File]::ReadAllText($a, [Text.Encoding]::UTF8).TrimStart([char]0xFEFF) | ConvertFrom-Json; return $j } catch { return $null }   # quem chama usa @()
}

function Get-EstadoVigiaPainel {
    # O Vigia dentro do painel (um só aplicativo): situação, perguntas "Foi você?" e os últimos vereditos dele
    $t = Test-VigiaInstalado
    $r = @{ instalado = ($t.estado -ne 'sem-pacote'); estado = $t.estado; detalhe = $t.detalhe; modo = ''; perguntas = @(); recentes = @(); ultimaConferencia = ''; ultimaVerifWG = '' }
    if ($t.estado -in 'sem-pacote', 'sumiu') { return $r }
    $e = Read-JsonVigia 'estado.json'
    if ($e) { $r.modo = "$($e.modo)"; $r.ultimaConferencia = "$($e.ultimaConfVigia)"; $r.ultimaVerifWG = "$($e.ultimaVerifWG)" }
    $al = @(Read-JsonVigia 'alertas.json'); $al = @($al | Where-Object { $_ })
    $r.perguntas = @($al | Where-Object { $_.pergunta -and -not $_.resposta } | Select-Object -Last 10 | ForEach-Object {
        $vale = 'só para este aviso'; if ("$($_.selo)" -and "$($_.chave)") { $vale = "$DiasConfianca dias ($($_.selo))" }
        if ([int]$_.arquivoProg) { $vale = 'para este arquivo, enquanto ele não for trocado' }
        elseif ([int]$_.programa -or $_.legado) { $vale = "para o programa inteiro por $DiasConfianca dias: os outros arquivos dele só são avisados abaixo de $MinConfianca% de confiança" }
        @{ id = [int]$_.id; quando = "$($_.quando)"; titulo = "$($_.titulo)"; explicacao = "$($_.explicacao)"; pergunta = "$($_.pergunta)"; vale = $vale } })
    $r.recentes = @($al | Where-Object { $_.resposta -ne 'historico' } | Select-Object -Last 6 | ForEach-Object {
        @{ id = [int]$_.id; quando = "$($_.quando)"; titulo = "$($_.titulo)"; veredito = "$($_.veredito)"; resposta = "$($_.resposta)"; respostaTexto = "$($_.respostaTexto)"; recomendacao = "$($_.recomendacao)"; msg = "$($_.msg)" } })
    # Para o gráfico: quantos avisos o Vigia classificou em cada veredito nas últimas 24 h
    $lim = (Get-Date).AddHours(-24).ToString('yyyy-MM-dd HH:mm:ss'); $cont = [ordered]@{ 'grave' = 0; 'atencao' = 0; 'perguntar' = 0; 'inofensivo' = 0; 'alarme-falso' = 0 }
    foreach ($x in @($al | Where-Object { "$($_.quando)" -ge $lim })) { $k = "$($x.veredito)"; if ($cont.Contains($k)) { $cont[$k]++ } }
    $r.contagem = $cont
    return $r
}

function Get-GraficoAlertas {
    # Gráfico do Resumo: alertas por hora nas últimas 24 h (atenção = ALERTA; grave = CRITICO ou ISOLADO)
    $agora = Get-Date; $ini = $agora.AddHours(-23).Date.AddHours($agora.AddHours(-23).Hour)
    $horas = @(); for ($i = 0; $i -lt 24; $i++) { $horas += [ordered]@{ h = $ini.AddHours($i).ToString('HH'); dia = $ini.AddHours($i).ToString('yyyy-MM-dd HH'); atencao = 0; grave = 0 } }
    $idx = @{}; for ($i = 0; $i -lt 24; $i++) { $idx[$horas[$i].dia] = $i }
    if (Test-Path $ArqLog) {
        foreach ($l in @(Get-Content $ArqLog -Tail 4000 -Encoding UTF8)) {
            if ($l.Length -lt 22 -or $l -notmatch '^(\d{4}-\d\d-\d\d \d\d):\d\d:\d\d \[(ALERTA|CRITICO|ISOLADO)\]') { continue }
            if (-not $idx.ContainsKey($Matches[1])) { continue }
            if ($Matches[2] -eq 'ALERTA') { $horas[$idx[$Matches[1]]].atencao++ } else { $horas[$idx[$Matches[1]]].grave++ }
        }
    }
    return @($horas | ForEach-Object { @{ h = $_.h; atencao = $_.atencao; grave = $_.grave } })
}

function Add-RespostaVigia([int]$Id, [string]$Resposta) {
    # Resposta dada no painel: vai para a pasta do Vigia (só Administradores alteram), que ele lê em até 3 s
    if ($Resposta -notin 'sim', 'nao', 'naosei') { return 'Resposta invalida.' }
    $al = @(@(Read-JsonVigia 'alertas.json') | Where-Object { $_ -and [int]$_.id -eq $Id }) | Select-Object -First 1
    if (-not $al) { return 'Nao achei essa pergunta do Vigia.' }
    if ($al.resposta) { return 'Essa pergunta ja foi respondida.' }
    $arq = Join-Path $PastaVigiaIns 'respostas.json'
    $l = @(); if (Test-Path -LiteralPath $arq) { $l = @(Read-JsonVigia 'respostas.json') | Where-Object { $_ } }
    $l = @(@($l) + [pscustomobject]@{ id = $Id; resposta = $Resposta; quando = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') })
    [IO.File]::WriteAllText($arq, (ConvertTo-Json -InputObject @($l) -Depth 3), (New-Object Text.UTF8Encoding $false))
    $txt = @{ sim = 'Fui eu'; nao = 'Nao fui eu'; naosei = 'Nao sei' }[$Resposta]
    Write-Log 'INFO' "Resposta '$txt' dada no painel para a pergunta do Vigia: $($al.titulo)"
    return "Resposta enviada ao Vigia: $txt."
}

function Step-AvisosVigia {
    # Um só aplicativo: os avisos do Vigia saem pelo ícone do WebGuardian enquanto ele está funcionando
    $arq = Join-Path $PastaVigiaIns 'avisos.json'
    if (-not (Test-Path -LiteralPath $arq)) { return }
    $l = @(@(Read-JsonVigia 'avisos.json') | Where-Object { $_ })
    Remove-Item -LiteralPath $arq -Force -ErrorAction SilentlyContinue
    foreach ($a in @($l | Select-Object -Last 3)) { Show-Alerta "$($a.titulo -replace '^Vigia', 'WebGuardian Vigia')" "$($a.texto)" }
}

function Test-VigiaJunto {
    # A cada 10 min: o Vigia oficial está instalado e rodando? Se sumiu ou foi alterado, reinstala a cópia assinada.
    if ((Get-Date) -lt $script:ProxTesteVigia) { return }
    $script:ProxTesteVigia = (Get-Date).AddMinutes(10)
    $t = Test-VigiaInstalado
    if ($t.estado -eq 'sem-pacote') { return }
    if ($t.estado -eq 'pacote-alterado') {
        if (-not $script:AvisouVigiaPacote) { $script:AvisouVigiaPacote = $true; Write-Log 'CRITICO' "Vigia: $($t.detalhe). Reinstale o WebGuardian (versao oficial)."; Show-Alerta 'WebGuardian: CRITICO' 'A copia do Vigia guardada pelo WebGuardian foi alterada. Reinstale a versao oficial.' }
        return
    }
    $script:AvisouVigiaPacote = $false
    if ($t.estado -in 'sumiu', 'alterado') {
        # Não atrapalha uma instalação em andamento; no máximo 3 reinstalações por hora
        if (@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { "$($_.CommandLine)" -match '(?i)Vigia\.ps1.*-(Instalar|Desinstalar)' }).Count) { return }
        $hora = (Get-Date).AddHours(-1); foreach ($x in @($script:VigiaReinstalacoes)) { if ($x -lt $hora) { $script:VigiaReinstalacoes.Remove($x) } }
        if ($script:VigiaReinstalacoes.Count -ge 3) { return }
        [void]$script:VigiaReinstalacoes.Add((Get-Date))
        $nivel = 'ALERTA'; if ($t.estado -eq 'alterado') { $nivel = 'CRITICO' }
        Write-Log $nivel "Vigia: $($t.detalhe). O WebGuardian vai reinstalar a copia oficial."
        if ($t.estado -eq 'alterado') { Show-Alerta 'WebGuardian: Vigia alterado' 'O Vigia instalado nao era a copia oficial. O WebGuardian reinstalou a versao assinada.' }
        [void](Install-VigiaJunto $Pasta "reinstalacao: $($t.estado)")
        return
    }
    # Instalado e oficial: está rodando? (a tarefa dele também religa a cada 5 min)
    $rodando = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { "$($_.CommandLine)" -like '*GuardiaoVigia\Vigia.ps1*-Rodar*' }).Count
    if ($rodando) { $script:VigiaParadoVezes = 0; return }
    $script:VigiaParadoVezes++
    if ($script:VigiaParadoVezes -ge 2) {
        Write-Log 'ALERTA' 'Vigia parado ha mais de 10 min: o WebGuardian religou a tarefa dele.'
        Start-ScheduledTask -TaskName $NomeTarefaVigia -ErrorAction SilentlyContinue
        $script:VigiaParadoVezes = 0
    }
}

$script:Autenticidade = $null
$script:ProxAutenticidade = [datetime]::MinValue
function Update-Autenticidade {
    # Confere os arquivos INSTALADOS contra a assinatura oficial (na partida e a cada 10 min).
    # Pega, por exemplo, um programa malicioso que tente trocar o WebGuardian por uma versão adulterada.
    $mapa = @{ 'WebGuardian.ps1' = (Join-Path $Pasta 'Guardiao.ps1'); 'painel.html' = (Join-Path $Pasta 'painel.html') }
    $v = Test-Autenticidade (Join-Path $Pasta 'assinatura') $Pasta $mapa
    $antes = $script:Autenticidade
    $script:Autenticidade = $v
    $script:ProxAutenticidade = (Get-Date).AddMinutes(10)
    $detalhe = @($v.problemas) -join '; '
    if (-not $antes) {
        if ($v.estado -eq 'oficial') { Write-Log 'INFO' "Versao oficial verificada: $($v.versao), assinatura $($v.impressao)" }
        else { Write-Log 'ALERTA' "Esta instalacao do WebGuardian NAO e a versao oficial ($($v.estado)): $detalhe" }
    } elseif ($antes.estado -eq 'oficial' -and $v.estado -ne 'oficial') {
        Write-Log 'CRITICO' "Arquivos do WebGuardian foram ALTERADOS depois de instalados: $detalhe"
        Show-Alerta 'WebGuardian: CRITICO' 'Os arquivos do WebGuardian foram alterados por alguem ou por algum programa. Reinstale a versao oficial.'
    } elseif ($antes.estado -ne 'oficial' -and $v.estado -eq 'oficial') {
        Write-Log 'INFO' "Versao oficial verificada: $($v.versao), assinatura $($v.impressao)"
    }
}

$NomeAtalhoAntigo = 'Guardi' + [char]0xE3 + 'o.lnk'   # "Guardião.lnk" (versões até 1.6.1)

function Set-AtalhosApp([string]$Exe, [string]$Nome) {
    # Cria os atalhos no Menu Iniciar e na Área de Trabalho
    $shell = New-Object -ComObject WScript.Shell
    foreach ($dir in [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs')) {
        try {
            $lnk = $shell.CreateShortcut((Join-Path $dir "$Nome.lnk"))
            $lnk.TargetPath = $Exe; $lnk.WorkingDirectory = (Split-Path $Exe); $lnk.IconLocation = "$Exe,0"
            $lnk.Description = "$Nome - painel de protecao"
            $lnk.Save()
        } catch { }
    }
}
function Remove-AtalhosApp([string]$Arquivo) {
    foreach ($dir in [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs')) { Remove-Item (Join-Path $dir $Arquivo) -ErrorAction SilentlyContinue }
}

function New-AcaoMonitor([string]$Destino, [switch]$Simples) {
    # Bug B1: o powershell.exe é programa de console, e a janela preta piscava ao ligar o PC antes do -WindowStyle Hidden.
    # O conhost.exe --headless (Windows 10 1809 ou mais novo) abre o console sem janela nenhuma.
    $args0 = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Destino`" -Monitorar"
    $conhost = Join-Path $env:windir 'System32\conhost.exe'
    if (-not $Simples -and [Environment]::OSVersion.Version.Build -ge 17763 -and (Test-Path -LiteralPath $conhost)) {
        return New-ScheduledTaskAction -Execute $conhost -Argument "--headless powershell.exe $args0"
    }
    return New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $args0
}

$LancadorApp = Join-Path $Pasta 'app\abrir-painel.ps1'     # lançador do app sem o .exe (Controle Inteligente de Aplicativos)
$AtalhoLancador = Join-Path $Pasta 'app\WebGuardian.lnk'    # o monitor abre por aqui, via explorer, como usuário comum

function Get-CodigoLancador {
    # O WebGuardian.exe só pede um link ao monitor e abre o painel no motor do Microsoft Edge em MODO APP (janela
    # própria, sem barra de endereço, perfil separado). Este lançador faz o mesmo pelo powershell.exe do Windows,
    # assinado pela Microsoft, que o Controle Inteligente de Aplicativos permite. É a MESMA janela de aplicativo.
    return @'
# WebGuardian - abre o painel numa janela de aplicativo (motor do Microsoft Edge em modo app), como usuario comum.
# Gerado pelo WebGuardian (usado quando o Controle Inteligente de Aplicativos bloqueia o WebGuardian.exe).
$pasta = Join-Path $env:LOCALAPPDATA 'Guardiao'
New-Item -ItemType Directory -Force -Path $pasta | Out-Null
$resp = Join-Path $pasta 'app.url'; Remove-Item -LiteralPath $resp -Force -ErrorAction SilentlyContinue
New-Item -ItemType File -Force -Path (Join-Path $pasta 'abrir-app') | Out-Null
for ($i = 0; $i -lt 900 -and -not (Test-Path -LiteralPath $resp); $i++) { Start-Sleep -Milliseconds 100 }
if (-not (Test-Path -LiteralPath $resp)) {
    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show('O monitor do WebGuardian nao respondeu. Reinicie o computador ou rode o INSTALAR WEBGUARDIAN.bat de novo.', 'WebGuardian')
    exit
}
$url = ''; try { $url = ([IO.File]::ReadAllText($resp)).Trim() } catch { }
Remove-Item -LiteralPath $resp -Force -ErrorAction SilentlyContinue
if ($url -notmatch '^http://127\.0\.0\.1:\d{2,5}/entrar\?c=[0-9a-f]{32,64}$') { exit }   # so o link do proprio PC
$edge = $null
foreach ($k in 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe') {
    $v = (Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).'(default)'; if ($v -and (Test-Path -LiteralPath $v)) { $edge = $v; break }
}
if (-not $edge) { foreach ($pf in ${env:ProgramFiles(x86)}, $env:ProgramFiles) { $c = Join-Path "$pf" 'Microsoft\Edge\Application\msedge.exe'; if ($pf -and (Test-Path -LiteralPath $c)) { $edge = $c; break } } }
if (-not $edge) { Start-Process $url; exit }
Start-Process -FilePath $edge -ArgumentList @("--app=`"$url`"", "--user-data-dir=`"$(Join-Path $pasta 'perfil-app')`"", '--window-size=1360,900',
    '--no-first-run', '--no-default-browser-check', '--disable-sync', '--disable-features=msEdgeSidebarV2,msHubApps,EdgeCollections')
'@
}

function Install-LancadorApp {
    $dirApp = Join-Path $Pasta 'app'
    New-Item -ItemType Directory -Force -Path $dirApp | Out-Null
    icacls $dirApp /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null   # usuários só leem/executam; só Administrador altera
    if ($DirScript) { $ico = Join-Path $DirScript 'app\webguardian.ico'; if (Test-Path -LiteralPath $ico) { Copy-Item -LiteralPath $ico (Join-Path $dirApp 'webguardian.ico') -Force -ErrorAction SilentlyContinue } }
    [IO.File]::WriteAllText($LancadorApp, (Get-CodigoLancador), (New-Object Text.UTF8Encoding $true))
    $icone = Join-Path $dirApp 'webguardian.ico'; if (-not (Test-Path -LiteralPath $icone)) { $icone = 'imageres.dll,101' }
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($AtalhoLancador)
    $lnk.TargetPath = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$LancadorApp`""
    $lnk.WindowStyle = 7; $lnk.IconLocation = $icone; $lnk.Description = 'WebGuardian - painel de protecao'
    $lnk.Save()
}

function Set-AtalhosPainelNavegador([string]$Nome = 'WebGuardian') {
    # Atalhos que NÃO dependem do WebGuardian.exe: abrem a MESMA janela de aplicativo pelo lançador
    Install-LancadorApp
    foreach ($dir in [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs')) {
        try { Copy-Item -LiteralPath $AtalhoLancador -Destination (Join-Path $dir "$Nome.lnk") -Force } catch { }
    }
}

function Update-AtalhosPainel {
    # Na partida do monitor: com o Controle Inteligente de Aplicativos ligado, os atalhos que apontam para o
    # WebGuardian.exe não abririam nada; troca por atalhos que abrem o painel no navegador
    if (-not (Test-ControleInteligente)) { return }
    Install-LancadorApp   # sempre presente e atualizado (o monitor abre a janela do app por ele)
    $shell = New-Object -ComObject WScript.Shell; $trocar = $false
    foreach ($dir in [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs')) {
        $f = Join-Path $dir 'WebGuardian.lnk'
        if (Test-Path -LiteralPath $f) { try { $l = $shell.CreateShortcut($f); if ("$($l.TargetPath)" -like '*WebGuardian.exe' -or "$($l.Arguments)" -notmatch 'abrir-painel\.ps1') { $trocar = $true } } catch { } }
    }
    if ($trocar) { Set-AtalhosPainelNavegador; Write-Log 'INFO' 'Controle Inteligente de Aplicativos ligado: atalhos do WebGuardian passam a abrir a janela do app pelo lancador (nada foi desligado)' }
}

function Install-App([string]$Origem) {
    # Instala o WebGuardian.exe em C:\ProgramData\Guardiao\app (usuários só leem/executam; só Administrador altera)
    if (Test-ControleInteligente) {
        # O Windows bloquearia o app compilado aqui: atalhos pelo navegador (cooperando, sem desligar nada)
        Set-AtalhosPainelNavegador
        Remove-Item (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Painel Guardiao.lnk') -ErrorAction SilentlyContinue
        Remove-AtalhosApp $NomeAtalhoAntigo
        return $true
    }
    $exeOrig = Join-Path $Origem 'WebGuardian.exe'
    if (-not (Test-Path $exeOrig)) { return $false }
    $dirApp = Join-Path $Pasta 'app'
    New-Item -ItemType Directory -Force -Path $dirApp | Out-Null
    icacls $dirApp /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    Copy-Item $exeOrig (Join-Path $dirApp 'WebGuardian.exe') -Force
    Set-AtalhosApp (Join-Path $dirApp 'WebGuardian.exe') 'WebGuardian'
    # nome antigo: troca os atalhos "Guardião" pelos novos (o Guardiao.exe antigo fica só para a volta automática)
    Remove-AtalhosApp $NomeAtalhoAntigo
    Remove-Item (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Painel Guardiao.lnk') -ErrorAction SilentlyContinue
    return $true
}

function Start-Painel {
    # Modo avulso: usado só quando o monitor não está rodando
    $url = Test-PainelAtivo -Timeout 3 -AceitarOcupado
    if ($url) { Start-Process $url; return }
    if (-not (New-ServidorPainel)) { Write-Host 'Nao consegui abrir o painel.' -ForegroundColor Red; Start-Sleep 8; return }
    Start-Process $script:UrlPainel
    Write-Host 'Painel do WebGuardian aberto no navegador (modo avulso, o monitor nao esta rodando).' -ForegroundColor Cyan
    Write-Host 'Pode minimizar esta janela. Ela fecha sozinha 2 minutos depois que voce fechar a aba.'
    try {
        while ($script:Ouvinte.IsListening) {
            $ar = $script:Ouvinte.BeginGetContext($null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne(120000)) { break }
            Invoke-PedidoPainel ($script:Ouvinte.EndGetContext($ar))
        }
    } finally {
        $script:Ouvinte.Stop(); $script:Ouvinte.Close()
        Remove-Item $ArqPainel -ErrorAction SilentlyContinue
    }
}

# ===================== PROTEÇÃO POR SENHA DO DONO DO PC =====================
# Desinstalar (e reinstalar por outra conta) exige a SENHA do Windows de quem instalou.
$ArqConfig = Join-Path $Pasta 'config.json'

if (-not ('Guardiao.Auth' -as [type])) {
    Add-Type -Namespace Guardiao -Name Auth -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
public static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out IntPtr token);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
'@
}

function Get-Dono {
    if (Test-Path $ArqConfig) { try { return (Get-Content $ArqConfig -Raw | ConvertFrom-Json) } catch { } }
    return $null
}

function Test-SenhaDono([string]$Usuario, [string]$Senha, [string]$SidDono) {
    # Valida a senha no próprio Windows e confere se a conta é mesmo a do dono (pelo SID)
    if ([string]::IsNullOrEmpty($Senha)) { return $false }
    $dominio = '.'; $nome = $Usuario
    if ($Usuario -match '^(.+?)\\(.+)$') {
        $dominio = $Matches[1]; $nome = $Matches[2]
        if ($dominio -eq $env:COMPUTERNAME) { $dominio = '.' }
    } elseif ($Usuario -match '@') { $dominio = $null }
    foreach ($tipo in 2, 8) {   # 2 = interativo, 8 = rede (texto claro, só local)
        $tok = [IntPtr]::Zero
        if ([Guardiao.Auth]::LogonUser($nome, $dominio, $Senha, $tipo, 0, [ref]$tok)) {
            try { $sid = (New-Object System.Security.Principal.WindowsIdentity($tok)).User.Value }
            finally { [Guardiao.Auth]::CloseHandle($tok) | Out-Null }
            return ($sid -eq $SidDono)
        }
    }
    return $false
}

function Confirm-SenhaDono([string]$Motivo) {
    $dono = Get-Dono
    if ($dono) { $sidDono = $dono.SidDono; $nomeDono = $dono.UsuarioDono }
    else { $sidDono = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $nomeDono = "$env:USERDOMAIN\$env:USERNAME" }
    for ($i = 1; $i -le 3; $i++) {
        $cred = Get-Credential -UserName $nomeDono -Message "$Motivo`nDigite a SENHA do Windows da conta $nomeDono (nao o PIN). Se a conta for Microsoft, e a senha da conta Microsoft. Tentativa $i de 3."
        if (-not $cred) { Write-Log 'ALERTA' "$Motivo - cancelado pelo usuario"; return $false }
        if (Test-SenhaDono $cred.UserName $cred.GetNetworkCredential().Password $sidDono) {
            Write-Log 'INFO' "$Motivo - senha do dono confirmada"
            return $true
        }
        Write-Log 'ALERTA' "$Motivo - senha incorreta (tentativa $i de 3)"
        Write-Host 'Senha incorreta.' -ForegroundColor Red
    }
    Write-Log 'CRITICO' "$Motivo - BLOQUEADO apos 3 senhas incorretas"
    Show-Alerta 'WebGuardian: CRITICO' 'Alguem tentou desinstalar o WebGuardian com senha errada 3 vezes.'
    return $false
}

# ================================ COMANDOS ================================
switch ($PSCmdlet.ParameterSetName) {

    'Painel' { Start-Painel }

    'Status' {
        $itens = @(Get-Quarentena)
        if (-not $itens.Count) { Write-Host 'Nada em quarentena.' -ForegroundColor Green; break }
        $itens | Format-Table Id, Estado, Tipo, Alvo, Motivo, Quando -AutoSize -Wrap
        Write-Host "Log completo: $ArqLog"
    }

    'Liberar'       { Write-Host (Invoke-AcaoItem 'liberar' $Liberar) }
    'Apagar'        { Write-Host (Invoke-AcaoItem 'apagar' $Apagar) }
    'Confirmar'     { Write-Host (Invoke-AcaoItem 'confirmar' $Confirmar) }
    'IsolarRede'    { Write-Host (Invoke-IsolarRede) -ForegroundColor Red }
    'RestaurarRede' { Write-Host (Invoke-RestaurarRede) -ForegroundColor Green }

    'Instalar' {
        # Dono do PC: quem instalou primeiro. Outra conta só reinstala com a senha do dono.
        $eu = [Security.Principal.WindowsIdentity]::GetCurrent()
        $dono = Get-Dono
        if ($dono -and $dono.SidDono -ne $eu.User.Value) {
            if (-not (Confirm-SenhaDono 'Reinstalacao do WebGuardian por outra conta')) {
                Write-Host 'Instalacao CANCELADA.' -ForegroundColor Red; Read-Host 'Pressione Enter para fechar' | Out-Null; break
            }
        }
        if (-not $dono) {
            @{ SidDono = $eu.User.Value; UsuarioDono = $eu.Name; Desde = (Get-Date -Format 'yyyy-MM-dd HH:mm') } |
                ConvertTo-Json | Set-Content $ArqConfig -Encoding UTF8
        }
        $destino = Join-Path $Pasta 'Guardiao.ps1'
        $origemHtml = Join-Path $PSScriptRoot 'painel.html'
        # Só instala sem perguntar se a pasta for a versão oficial assinada, sem nenhum arquivo alterado
        if ($PSScriptRoot -ne $Pasta -and -not (Confirm-OrigemOficial $PSScriptRoot 'instalar')) {
            Write-Host 'Instalacao CANCELADA. Nada foi alterado no PC.' -ForegroundColor Red; Read-Host 'Pressione Enter para fechar' | Out-Null; break
        }
        if ($PSCommandPath -ne $destino) { Copy-Item $PSCommandPath $destino -Force }
        if ((Test-Path $origemHtml) -and $PSScriptRoot -ne $Pasta) { Copy-Item $origemHtml (Join-Path $Pasta 'painel.html') -Force }
        if ($PSScriptRoot -ne $Pasta) { Copy-AssinaturaInstalada $PSScriptRoot }
        # Ativa auditoria de logon/contas (no Windows Home costuma estar parcial)
        auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null  # Logon
        auditpol /set /subcategory:"{0CCE9235-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null  # Contas de usuario
        auditpol /set /subcategory:"{0CCE9237-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null  # Grupos de seguranca
        $acao = New-AcaoMonitor $destino
        $gat  = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
        $prin = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
        $conf = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName $NomeTarefa -Action $acao -Trigger $gat -Principal $prin -Settings $conf -Force | Out-Null
        # Reinicia o monitor para carregar a versão nova
        Stop-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
        Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*Guardiao.ps1*-Monitorar*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-ScheduledTask -TaskName $NomeTarefa
        # O Vigia faz parte do WebGuardian: instala junto (pacote oficial da mesma versão)
        if ($PSScriptRoot -ne $Pasta) { $rv = Install-VigiaJunto $PSScriptRoot 'instalacao'; if ($rv -eq 'ok') { Write-Host 'WebGuardian Vigia instalado junto (escudo perto do relogio).' -ForegroundColor Green } elseif ($rv -ne 'sem Vigia no pacote') { Write-Host "Aviso: o Vigia nao foi instalado ($rv)." -ForegroundColor Yellow } }

        # App WebGuardian.exe (atalhos "WebGuardian" no Menu Iniciar e na Área de Trabalho).
        # Sem o .exe na pasta, cai no atalho antigo, que abre o painel no navegador.
        Unblock-Origem $DirScript
        Build-App $DirScript | Out-Null
        $temApp = Install-App $DirScript
        if (-not $temApp) { try {
            $atalho = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Painel Guardiao.lnk'
            $lnk = (New-Object -ComObject WScript.Shell).CreateShortcut($atalho)
            $lnk.TargetPath = 'powershell.exe'
            $cmd = '$g = Join-Path $env:LOCALAPPDATA ''Guardiao\abrir-painel''; New-Item -ItemType File -Force -Path $g | Out-Null; ' +
                   'for ($i = 0; $i -lt 25 -and (Test-Path $g); $i++) { Start-Sleep -Milliseconds 200 }; ' +
                   'if (Test-Path $g) { Remove-Item $g; Start-Process powershell -Verb RunAs -ArgumentList ''-NoProfile -ExecutionPolicy Bypass -WindowStyle Minimized -File "' + $destino + '" -Painel'' }'
            $lnk.Arguments = "-NoProfile -WindowStyle Hidden -Command `"$($cmd.Replace('"', '\"'))`""
            $lnk.WindowStyle = 7
            $lnk.IconLocation = 'imageres.dll,101'
            $lnk.Save()
        } catch { } }

        Write-Log 'INFO' "WebGuardian $VersaoGuardiao instalado (app: $temApp)"
        Write-Host ''
        Write-Host '=============================================================' -ForegroundColor Green
        Write-Host ' WEBGUARDIAN INSTALADO E MONITORANDO' -ForegroundColor Green
        Write-Host ' - Ja esta rodando em segundo plano (inicia sozinho no logon)' -ForegroundColor Green
        Write-Host ' - Icone de escudo perto do relogio: 2 cliques abre o painel' -ForegroundColor Green
        if ($temApp) { Write-Host ' - App "WebGuardian" no Menu Iniciar e na Area de Trabalho' -ForegroundColor Green }
        else { Write-Host ' - Atalho "Painel Guardiao" na Area de Trabalho' -ForegroundColor Green }
        Write-Host '=============================================================' -ForegroundColor Green
        Write-Host 'Abrindo o painel' -NoNewline
        $url = $null
        $url = Wait-PainelAtivo 90
        if ($url) { if ($temApp) { Open-Painel } else { Start-Process $url }; Start-Sleep 2 } else { Start-Painel }
    }

    'Menu' {
        while ($true) {
            Clear-Host
            $pend = @(Get-Quarentena | Where-Object Estado -eq 'ISOLADO').Count
            Write-Host '================ WEBGUARDIAN (modo texto) ================' -ForegroundColor Cyan
            Write-Host " Itens isolados aguardando voce: $pend"
            Write-Host ' 1) Ver itens   2) Liberar   3) Apagar ameaca   4) Abrir painel HTML   0) Sair'
            switch (Read-Host 'Escolha') {
                '1' { & $PSCommandPath -Status }
                '2' { $id = Read-Host 'Numero do item (ou "todos")'; if ($id) { & $PSCommandPath -Liberar $id } }
                '3' { $id = Read-Host 'Numero do item'; if ($id) { & $PSCommandPath -Apagar $id } }
                '4' { Open-Painel }
                '0' { exit }
            }
            Read-Host "`nEnter para voltar" | Out-Null
        }
    }

    'Atualizar' {
        Write-Host '=== ATUALIZAR O WEBGUARDIAN ===' -ForegroundColor Cyan
        $destino = Join-Path $Pasta 'Guardiao.ps1'
        if (-not (Test-Path $destino) -or -not (Get-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue)) {
            Write-Host 'O WebGuardian ainda nao esta instalado neste PC. Use INSTALAR WEBGUARDIAN.bat.' -ForegroundColor Yellow
            Read-Host 'Pressione Enter para fechar' | Out-Null; break
        }
        if ($DirScript -eq $Pasta) {
            Write-Host 'Rode o ATUALIZAR WEBGUARDIAN.bat a partir da pasta onde voce baixou/extraiu a versao nova do WebGuardian.' -ForegroundColor Yellow
            Read-Host 'Pressione Enter para fechar' | Out-Null; break
        }
        # Outra conta só atualiza com a senha do dono (igual à reinstalação)
        $dono = Get-Dono
        if ($dono -and $dono.SidDono -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
            if (-not (Confirm-SenhaDono 'Atualizacao do WebGuardian por outra conta')) { Write-Host 'Atualizacao CANCELADA.' -ForegroundColor Red; Read-Host 'Pressione Enter para fechar' | Out-Null; break }
        }
        $novoHtml = Join-Path $DirScript 'painel.html'
        if (-not (Test-Path $novoHtml) -or -not ((Get-Content $novoHtml -Raw -Encoding UTF8).Contains('__TOKEN__'))) {
            Write-Host "painel.html nao encontrado ou invalido em $DirScript. Nada foi alterado." -ForegroundColor Red
            Read-Host 'Pressione Enter para fechar' | Out-Null; break
        }
        # A versão nova é a oficial, sem nenhum arquivo alterado?
        if (-not (Confirm-OrigemOficial $DirScript 'atualizar com')) {
            Write-Host 'Atualizacao CANCELADA. A versao instalada continua igual.' -ForegroundColor Red; Read-Host 'Pressione Enter para fechar' | Out-Null; break
        }
        $vAtual = 'anterior a 1.5.0'
        $m = Select-String -LiteralPath $destino -Pattern "^\`$VersaoGuardiao\s*=\s*'([^']+)'" | Select-Object -First 1
        if ($m) { $vAtual = $m.Matches[0].Groups[1].Value }
        $mudouScript = (Get-FileHash $destino).Hash -ne (Get-FileHash $PSCommandPath).Hash
        $htmlInst = Join-Path $Pasta 'painel.html'
        $mudouPainel = -not (Test-Path $htmlInst) -or (Get-FileHash $htmlInst).Hash -ne (Get-FileHash $novoHtml).Hash
        Unblock-Origem $DirScript
        Build-App $DirScript | Out-Null
        $novoExe = Join-Path $DirScript 'WebGuardian.exe'; $exeInst = Join-Path $Pasta 'app\WebGuardian.exe'
        $mudouApp = (Test-Path $novoExe) -and (-not (Test-Path $exeInst) -or (Get-FileHash $exeInst).Hash -ne (Get-FileHash $novoExe).Hash)
        if ($mudouApp) { $mudouPainel = $true }
        Write-Host "Versao instalada: $vAtual   ->   versao nova: $VersaoGuardiao"
        Write-Host ("Programa: {0}   Painel: {1}   App: {2}" -f $(if ($mudouScript) { 'muda' } else { 'igual' }), $(if ($mudouPainel) { 'muda' } else { 'igual' }), $(if ($mudouApp) { 'muda' } elseif (Test-Path $novoExe) { 'igual' } else { 'nao incluido' }))
        if (-not $mudouScript -and -not $mudouPainel) {
            Copy-AssinaturaInstalada $DirScript   # o monitor reconfere em até 10 min
            $rv = Install-VigiaJunto $DirScript 'atualizacao'; if ($rv -eq 'ok') { Write-Host 'WebGuardian Vigia conferido e atualizado junto.' -ForegroundColor Green }
            Write-Host 'Ja esta tudo atualizado. Nada a fazer.' -ForegroundColor Green
            Read-Host 'Pressione Enter para fechar' | Out-Null; break
        }

        # 1) backup da versão instalada (para voltar atrás se precisar)
        $rotulo = 'versao-antiga'; if ($m) { $rotulo = "v$vAtual" }
        $bk = Join-Path $Pasta ("backup\" + (Get-Date -Format 'yyyy-MM-dd_HH-mm-ss') + "_$rotulo")
        New-Item -ItemType Directory -Force -Path $bk | Out-Null
        Copy-Item $destino, $htmlInst -Destination $bk -Force -ErrorAction SilentlyContinue
        if (Test-Path $exeInst) { Copy-Item $exeInst -Destination $bk -Force -ErrorAction SilentlyContinue }
        $assInst = Join-Path $Pasta 'assinatura'
        if (Test-Path $assInst) { Copy-Item $assInst -Destination (Join-Path $bk 'assinatura') -Recurse -Force -ErrorAction SilentlyContinue }
        Write-Host "Backup da versao anterior: $bk"

        # 2) para o monitor e o painel antigos
        Stop-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
        Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.ProcessId -ne $PID -and ($_.CommandLine -like '*Guardiao.ps1*-Monitorar*' -or $_.CommandLine -like '*Guardiao.ps1*-Painel*') } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Remove-Item $ArqPainel -ErrorAction SilentlyContinue
        Start-Sleep 1

        # 3) copia a versão nova e sobe o monitor
        Copy-Item $PSCommandPath $destino -Force
        Copy-Item $novoHtml $htmlInst -Force
        Copy-AssinaturaInstalada $DirScript
        $temApp = Install-App $DirScript
        if ($temApp) { Write-Host 'App WebGuardian.exe instalado (Menu Iniciar e Area de Trabalho)' }
        # 2.1 (bug B1): quem já tinha a tarefa antiga passa a iniciar o monitor sem a janela preta
        try { Set-ScheduledTask -TaskName $NomeTarefa -Action (New-AcaoMonitor $destino) -ErrorAction Stop | Out-Null } catch { Write-Host "Aviso: nao consegui trocar a forma de iniciar o monitor ($_)." -ForegroundColor Yellow }
        Start-ScheduledTask -TaskName $NomeTarefa
        Write-Host 'Iniciando a versao nova (o painel leva uns 15 s para ficar pronto)' -NoNewline
        $url = $null
        $url = Wait-PainelAtivo 90

        if ($url) {
            Write-Log 'INFO' "WebGuardian atualizado de $vAtual para $VersaoGuardiao (backup em $bk)"
            # O Vigia atualiza junto, só depois de a versão nova do WebGuardian subir (sempre na mesma versão)
            $rv = Install-VigiaJunto $DirScript 'atualizacao'
            Write-Host ''
            Write-Host "WEBGUARDIAN ATUALIZADO PARA A VERSAO $VersaoGuardiao" -ForegroundColor Green
            if ($rv -eq 'ok') { Write-Host "WebGuardian Vigia atualizado junto para a $VersaoGuardiao" -ForegroundColor Green }
            elseif ($rv -ne 'sem Vigia no pacote') { Write-Host "Aviso: o Vigia nao foi atualizado agora ($rv). O monitor tenta de novo sozinho." -ForegroundColor Yellow }
            if ($temApp) { Open-Painel } else { Start-Process $url }
        } else {
            # 4) a versão nova não subiu: volta a anterior automaticamente
            Write-Host 'A versao nova nao respondeu em 90 s. Voltando para a versao anterior...' -ForegroundColor Red
            Stop-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
            try { Set-ScheduledTask -TaskName $NomeTarefa -Action (New-AcaoMonitor $destino -Simples) -ErrorAction Stop | Out-Null } catch { }   # a forma antiga de iniciar, que toda versão entende
            Copy-Item (Join-Path $bk 'Guardiao.ps1') $destino -Force
            if (Test-Path (Join-Path $bk 'painel.html')) { Copy-Item (Join-Path $bk 'painel.html') $htmlInst -Force }
            Remove-Item $assInst -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path (Join-Path $bk 'assinatura')) { Copy-Item (Join-Path $bk 'assinatura') $assInst -Recurse -Force }
            if (Test-Path (Join-Path $bk 'WebGuardian.exe')) { Copy-Item (Join-Path $bk 'WebGuardian.exe') $exeInst -Force }
            elseif ($temApp) {
                # a versão anterior era o "Guardião": volta o app e os atalhos antigos
                Remove-AtalhosApp 'WebGuardian.lnk'
                Remove-Item $exeInst -Force -ErrorAction SilentlyContinue
                $exeAntigo = Join-Path $Pasta 'app\Guardiao.exe'
                if (Test-Path $exeAntigo) { Set-AtalhosApp $exeAntigo ('Guardi' + [char]0xE3 + 'o') }
                else { Remove-Item (Join-Path $Pasta 'app') -Recurse -Force -ErrorAction SilentlyContinue }
            }
            Start-ScheduledTask -TaskName $NomeTarefa
            Write-Log 'ALERTA' "Atualizacao para $VersaoGuardiao falhou ao iniciar; versao $vAtual restaurada"
            Write-Host "Versao $vAtual restaurada. Nada se perdeu. Me mande o arquivo $ArqLog para eu ver o que houve." -ForegroundColor Yellow
        }
        Read-Host 'Pressione Enter para fechar' | Out-Null
    }

    'Desinstalar' {
        Write-Host '=== DESINSTALAR O WEBGUARDIAN ===' -ForegroundColor Yellow
        if (-not (Confirm-SenhaDono 'Desinstalacao do WebGuardian')) {
            Write-Host 'Desinstalacao CANCELADA. O WebGuardian continua protegendo o PC.' -ForegroundColor Red
            Read-Host 'Pressione Enter para fechar' | Out-Null
            break
        }
        # O Vigia sai junto (antes do monitor, para ele não entrar em "cobertura" achando que o WebGuardian caiu)
        $vigiaIns = Join-Path $PastaVigiaIns 'Vigia.ps1'
        if (Test-Path -LiteralPath $vigiaIns) {
            try { Start-Process powershell.exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "`"$vigiaIns`"", '-Desinstalar', '-Silencioso') -WindowStyle Hidden -Wait -ErrorAction Stop; Write-Host 'WebGuardian Vigia desinstalado junto.' } catch { Write-Host "Aviso: nao consegui desinstalar o Vigia ($_)." -ForegroundColor Yellow }
        }
        Remove-Item (Join-Path $Pasta 'vigia') -Recurse -Force -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $NomeTarefa -Confirm:$false -ErrorAction SilentlyContinue
        Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*Guardiao.ps1*-Monitorar*' -or $_.CommandLine -like '*Guardiao.ps1*-Painel*' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Remove-Item (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Painel Guardiao.lnk') -ErrorAction SilentlyContinue
        Remove-AtalhosApp 'WebGuardian.lnk'; Remove-AtalhosApp $NomeAtalhoAntigo
        Get-Process WebGuardian, Guardiao -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Remove-Item (Join-Path $Pasta 'app') -Recurse -Force -ErrorAction SilentlyContinue
        if ((Read-Host 'Remover tambem os BLOQUEIOS de firewall que o WebGuardian criou? (s/n)') -eq 's') {
            Get-NetFirewallRule -Group $GrupoFirewall -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            Get-NetFirewallRule -Group 'WebGuardian Vigia' -ErrorAction SilentlyContinue | Remove-NetFirewallRule   # os do Vigia também
            Write-Host 'Bloqueios de firewall removidos.'
        } else { Write-Host 'Bloqueios de firewall mantidos (IPs e programas continuam bloqueados).' }
        foreach ($arq in 'Guardiao.ps1', 'painel.html', 'painel_ativo.json', 'config.json') {
            Remove-Item (Join-Path $Pasta $arq) -Force -ErrorAction SilentlyContinue
        }
        Write-Log 'INFO' 'WebGuardian DESINSTALADO pelo dono (senha confirmada)'
        Write-Host ''
        Write-Host 'WebGuardian desinstalado. O historico (guardiao.log e quarentena.json) ficou em' -ForegroundColor Green
        Write-Host "$Pasta para consulta." -ForegroundColor Green
        Read-Host 'Pressione Enter para fechar' | Out-Null
    }

    'Monitorar' {
        # PC ligado de novo? arquiva a atividade da sessão anterior e começa do zero
        try { Start-SessaoAtividade } catch { $script:InicioSessao = Get-HoraLigado }
        if ($script:NovaSessao) { Write-Log 'INFO' "Nova sessão: PC ligado em $($script:InicioSessao.ToString('dd/MM/yyyy')) às $($script:InicioSessao.ToString('HH:mm')). A atividade da sessão anterior foi arquivada." $script:InicioSessao }
        Write-Log 'INFO' "WebGuardian $VersaoGuardiao iniciado (intervalo ${IntervaloSegundos}s, somente alertar: $SomenteAlertar)"
        Initialize-Icone
        try { Update-Autenticidade } catch { Write-Log 'INFO' "Erro ao conferir a assinatura oficial: $_" }
        try { Update-AtalhosPainel } catch { }   # Controle Inteligente de Aplicativos ligado: atalhos pelo navegador
        # Painel fica sempre no ar dentro do monitor (abrir = instantâneo)
        if (-not (Test-Path $PastaUsuario)) { New-Item -ItemType Directory -Path $PastaUsuario -Force | Out-Null }
        Remove-Item $ArqGatilho -ErrorAction SilentlyContinue
        if (New-ServidorPainel) {
            Write-Log 'INFO' "Painel disponivel na porta $($script:Porta)"
            try { Get-EstadoPainel | Out-Null } catch { }   # aquece o cache: 1a abertura ja e rapida
        }
        Initialize-Base
        try { Start-VigiaDownloads } catch { Write-Log 'INFO' "Erro ao iniciar a verificacao de downloads: $_" }
        # Sessão nova: lê o registro de segurança desde que o PC ligou (quem entrou, senhas erradas, acessos remotos).
        # Só o WebGuardian reiniciou (ex.: atualização): olha os últimos 5 minutos.
        $desde = (Get-Date).AddMinutes(-5)
        if ($script:NovaSessao -and $script:InicioSessao) { $desde = $script:InicioSessao.AddMinutes(-1) }
        $ciclo = 0
        try {
            while ($true) {
                $agora = Get-Date
                try { Test-Logons    $desde } catch { Write-Log 'INFO' "Erro logons: $_" }
                Step-Painel
                try { Test-Servicos  $desde } catch { Write-Log 'INFO' "Erro servicos: $_" }
                try { Test-Conexoes         } catch { Write-Log 'INFO' "Erro conexoes: $_" }
                Step-Painel
                if ($ciclo % 4 -eq 0) {
                    try { Test-Persistencia } catch { Write-Log 'INFO' "Erro persistencia: $_" }
                    Step-Painel
                    try { Test-Defender     } catch { }
                    try { Test-Configuracoes } catch { Write-Log 'INFO' "Erro configuracoes: $_" }   # proxy, hosts, DNS, RDP, firewall
                    try { Test-Extensoes    } catch { Write-Log 'INFO' "Erro extensoes: $_" }
                }
                try { Test-Dispositivos } catch { }          # pendrive, teclado, celular, rede USB
                try { Step-AvisoVersao  } catch { }          # 1x por dia: versão nova no GitHub oficial?
                try { Get-EstadoVarredura | Out-Null } catch { }   # registra o fim da verificação mesmo com o painel fechado
                try { Step-SenhaCompactados } catch { }            # compactados com senha: por último, pede a senha
                try { Step-AtualizacaoDefender } catch { Write-Log 'INFO' "Erro na atualizacao do Defender: $_" }   # base sempre em dia
                if ((Get-Date) -ge $script:ProxAutenticidade) { try { Update-Autenticidade } catch { } }   # arquivos instalados intactos?
                try { Step-PedidoVigia } catch { Write-Log 'INFO' "Erro no pedido do Vigia: $_" }    # Atualizar vindo de versão antiga: instala o Vigia junto
                try { Test-VigiaJunto } catch { Write-Log 'INFO' "Erro ao conferir o Vigia: $_" }    # a cada 10 min: o Vigia oficial está instalado e rodando?
                try { Step-AvisosVigia } catch { }                                                   # avisos do Vigia pelo ícone do WebGuardian
                try { Step-ConfiaveisVencidos } catch { Write-Log 'INFO' "Erro ao conferir a validade dos confiaveis: $_" }   # 1x por hora: confiança vale 30 dias
                try { Step-VarreduraAutomatica } catch { Write-Log 'INFO' "Erro na verificacao automatica: $_" }   # 1x por dia, sem abrir nada
                try { Step-Agente } catch { Write-Log 'INFO' "Erro no agente do painel: $_" }   # análises, regras de emergência e relatório do dia
                $desde = $agora.AddSeconds(-10)   # sobreposicao; duplicados sao ignorados pelo RecordId
                $ciclo++
                # Espera atendendo: cliques no icone, atalho, o painel e os downloads
                $fim = (Get-Date).AddSeconds($IntervaloSegundos); $proxDl = Get-Date
                while ((Get-Date) -lt $fim) {
                    [System.Windows.Forms.Application]::DoEvents()
                    Step-Painel
                    Test-GatilhoPainel
                    try { Step-PedidoAtualizacao } catch { Write-Log 'INFO' "Erro no pedido de atualizacao: $_" }
                    if ((Get-Date) -ge $proxDl) { try { Step-Downloads } catch { Write-Log 'INFO' "Erro downloads: $_" }; try { Step-Programas } catch { Write-Log 'INFO' "Erro no contexto dos programas: $_" }; $proxDl = (Get-Date).AddSeconds(1) }
                    Start-Sleep -Milliseconds 100
                }
            }
        } finally {
            Stop-VigiaDownloads
            if ($script:Ouvinte) { $script:Ouvinte.Stop() }
            Remove-Item $ArqPainel -ErrorAction SilentlyContinue
            if ($script:Icone) { $script:Icone.Visible = $false; $script:Icone.Dispose() }
        }
    }
}
