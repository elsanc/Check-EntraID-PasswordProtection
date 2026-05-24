# Check Entra ID Password Protection (PowerShell GUI)

Uma ferramenta de engenharia de identidades desenvolvida em PowerShell (Windows Forms) que atua como uma esteira de pré-validação híbrida de senhas. O objetivo principal é simular o comportamento de aceitação e rejeição de senhas antes que as políticas entrem "a quente" em produção.

## 📋 Cenário Real e Motivação
Em projetos de implementação do **Entra ID Password Protection** integrado ao **Active Directory On-Premises**, validar a lógica de pontuação (*score*) e os termos banidos costuma ser um processo operacional lento. Os times de segurança muitas vezes precisam testar cenários forçando o reset de contas de teste via *Domain Admin* ou portais de *Self-Service Password Reset* (SSPR).

Este script remove o peso operacional, permitindo que analistas e engenheiros de segurança validem em lote o comportamento de centenas de estruturas de senhas instantaneamente através de uma interface visual amigável.

## 🚀 Funcionalidades
* **Validação em Duas Camadas:**
  1. **Camada Local (GPO):** Valida tamanho mínimo e critérios de complexidade configurados no domínio.
  2. **Camada de Nuvem (Entra ID):** Aplica normalização (incluindo tratamento de *Leet Speak* como `@` por `a`, `1` por `i`), detecção de termos banidos e cálculo de *score* estrutural.
* **Interface Gráfica Dinâmica (Windows Forms):** Exibe logs detalhados e recomendações técnicas de remediação para cada senha selecionada na tabela.
* **Relatório Executivo:** Exporta o resultado da auditoria em formato HTML limpo e profissional com apenas um clique.
* **Persistência de Dados:** Salva automaticamente as suas listas de senhas, termos customizados e banidas globais em uma estrutura JSON local.

## 🛠️ Como Usar
1. Faça o download ou clone este repositório.
2. Certifique-se de que os arquivos `termos.txt` e `senhas.txt` estejam na mesma pasta do script (eles serão gerados automaticamente se não existirem).
3. Execute o script com o PowerShell:
   ```powershell
   .\Check-EntraID-PasswordProtection.ps1
