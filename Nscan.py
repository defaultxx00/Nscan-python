#!/usr/bin/env python3
"""
Nscan - Ferramenta Avançada de Scanning com Nmap
Autor: Pentester Profissional
Versão: 1.0
"""

import subprocess
import sys
import os
import argparse
import json
from datetime import datetime

class Nscan:
    def __init__(self):
        self.version = "1.0"
        self.author = "Pentester Profissional"
        self.scan_types = {
            'forcado': '-T4 -A -v -sS -sV -sC -O --script vuln',
            'moderado': '-T3 -A -sS -sV -sC',
            'silencioso': '-T1 -sS --script safe',
            'completo': '-T4 -A -v -sS -sV -sC -O --script vuln,exploit,safe',
            'rapido': '-T5 -F',
            'vuln': '--script vuln',
            'exploit': '--script exploit'
        }
        
    def banner(self):
        print(f"""
╔═══════════════════════════════════════╗
║               N S C A N               ║
║      Ferramenta Avançada de Scan      ║
║            Versão {self.version}            ║
╚═══════════════════════════════════════╝
        """)
    
    def check_nmap_installed(self):
        """Verifica se o Nmap está instalado"""
        try:
            subprocess.run(['nmap', '--version'], capture_output=True, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False
    
    def run_scan(self, target, scan_type):
        """Executa o scan com Nmap"""
        if scan_type not in self.scan_types:
            print(f"❌ Tipo de scan '{scan_type}' não encontrado!")
            print("Tipos disponíveis:", ", ".join(self.scan_types.keys()))
            return None
        
        nmap_command = ['nmap'] + self.scan_types[scan_type].split() + [target]
        
        print(f"🎯 Iniciando scan {scan_type.upper()} em: {target}")
        print(f"📡 Comando: {' '.join(nmap_command)}")
        print("⏳ Executando...")
        
        try:
            result = subprocess.run(nmap_command, capture_output=True, text=True, check=True)
            return result.stdout
        except subprocess.CalledProcessError as e:
            print(f"❌ Erro ao executar Nmap: {e}")
            return None
    
    def analyze_vulnerabilities(self, nmap_output):
        """Analisa o output do Nmap e identifica vulnerabilidades"""
        vulnerabilities = []
        details = []
        
        lines = nmap_output.split('\n')
        
        for i, line in enumerate(lines):
            line = line.strip()
            
            # Detecta portas abertas
            if '/tcp' in line and 'open' in line:
                details.append(f"🔓 Porta aberta detectada: {line}")
            
            # Detecta serviços e versões
            if 'Service Info:' in line or 'Service detection performed' in line:
                service_info = line
                if i + 1 < len(lines):
                    service_info += " " + lines[i + 1].strip()
                details.append(f"🔍 Informação do serviço: {service_info}")
            
            # Detecta vulnerabilidades nos scripts
            if 'VULNERABLE:' in line:
                vuln_info = line
                # Coleta informações da vulnerabilidade
                j = i + 1
                while j < len(lines) and lines[j].startswith('|'):
                    vuln_info += "\n" + lines[j].strip()
                    j += 1
                vulnerabilities.append(f"🚨 {vuln_info}")
            
            # Detecta problemas de segurança
            if any(keyword in line.lower() for keyword in ['weak', 'vulnerable', 'exploit', 'cve-', 'risk', 'danger']):
                if line and not line.startswith('|_') and not line.startswith('Nmap'):
                    vulnerabilities.append(f"⚠️  Possível problema: {line}")
            
            # Detecta sistemas operacionais
            if 'OS details:' in line or 'Running:' in line:
                details.append(f"💻 Informação do SO: {line}")
        
        return vulnerabilities, details
    
    def generate_report(self, target, scan_type, nmap_output, vulnerabilities, details):
        """Gera relatório em formato txt"""
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        filename = f"nscan_report_{target.replace('/', '_')}_{timestamp}.txt"
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("=" * 60 + "\n")
            f.write("RELATÓRIO NSCAN - VULNERABILIDADES E ANÁLISE\n")
            f.write("=" * 60 + "\n\n")
            
            f.write(f"Alvo: {target}\n")
            f.write(f"Tipo de Scan: {scan_type}\n")
            f.write(f"Data/Hora: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Ferramenta: Nscan v{self.version}\n\n")
            
            f.write("=" * 60 + "\n")
            f.write("VULNERABILIDADES IDENTIFICADAS\n")
            f.write("=" * 60 + "\n\n")
            
            if vulnerabilities:
                for vuln in vulnerabilities:
                    f.write(f"{vuln}\n\n")
            else:
                f.write("Nenhuma vulnerabilidade crítica identificada.\n\n")
            
            f.write("=" * 60 + "\n")
            f.write("DETALHES E INFORMAÇÕES IMPORTANTES\n")
            f.write("=" * 60 + "\n\n")
            
            if details:
                for detail in details:
                    f.write(f"{detail}\n\n")
            else:
                f.write("Nenhum detalhe adicional identificado.\n\n")
            
            f.write("=" * 60 + "\n")
            f.write("SCAN COMPLETO DO NMAP\n")
            f.write("=" * 60 + "\n\n")
            f.write(nmap_output)
            
            f.write("\n" + "=" * 60 + "\n")
            f.write("RECOMENDAÇÕES DE SEGURANÇA\n")
            f.write("=" * 60 + "\n\n")
            
            # Recomendações baseadas nas vulnerabilidades encontradas
            if vulnerabilities:
                f.write("🔴 AÇÕES IMEDIATAS RECOMENDADAS:\n")
                f.write("- Fechar portas não essenciais\n")
                f.write("- Atualizar serviços vulneráveis\n")
                f.write("- Implementar regras de firewall mais restritivas\n")
                f.write("- Realizar patch dos sistemas identificados como vulneráveis\n")
                f.write("- Monitorar logs de segurança\n\n")
            else:
                f.write("🟢 STATUS: Nenhuma vulnerabilidade crítica identificada.\n")
                f.write("Recomendações gerais:\n")
                f.write("- Manter sistemas atualizados\n")
                f.write("- Realizar scans regularmente\n")
                f.write("- Implementar monitoramento contínuo\n")
        
        return filename
    
    def main(self):
        parser = argparse.ArgumentParser(description='Nscan - Ferramenta Avançada de Scanning')
        parser.add_argument('target', help='IP ou domínio do alvo')
        parser.add_argument('-t', '--type', choices=self.scan_types.keys(), 
                          default='moderado', help='Tipo de scan (padrão: moderado)')
        parser.add_argument('-v', '--version', action='store_true', help='Mostrar versão')
        
        args = parser.parse_args()
        
        if args.version:
            print(f"Nscan versão {self.version}")
            return
        
        self.banner()
        
        # Verifica se Nmap está instalado
        if not self.check_nmap_installed():
            print("❌ Nmap não encontrado! Instale com: sudo apt-get install nmap")
            sys.exit(1)
        
        # Executa o scan
        nmap_output = self.run_scan(args.target, args.type)
        
        if nmap_output is None:
            print("❌ Falha ao executar o scan.")
            sys.exit(1)
        
        print("✅ Scan concluído!")
        print("\n📊 Analisando resultados...")
        
        # Analisa vulnerabilidades
        vulnerabilities, details = self.analyze_vulnerabilities(nmap_output)
        
        # Gera relatório
        report_file = self.generate_report(args.target, args.type, nmap_output, vulnerabilities, details)
        
        # Mostra resumo
        print(f"\n📋 RESUMO DO SCAN:")
        print(f"   🎯 Alvo: {args.target}")
        print(f"   🔧 Tipo: {args.type}")
        print(f"   🚨 Vulnerabilidades: {len(vulnerabilities)}")
        print(f"   🔍 Detalhes importantes: {len(details)}")
        print(f"   📄 Relatório: {report_file}")
        
        if vulnerabilities:
            print(f"\n⚠️  ATENÇÃO: {len(vulnerabilities)} vulnerabilidades identificadas!")
            print("   Consulte o relatório para detalhes e ações recomendadas.")
        else:
            print(f"\n✅ Nenhuma vulnerabilidade crítica identificada.")

def main():
    if len(sys.argv) < 2:
        print("Uso: Nscan <alvo> [-t tipo_scan]")
        print("Exemplos:")
        print("  Nscan 192.168.1.1 -t forcado")
        print("  Nscan exemplo.com -t silencioso")
        print("  Nscan 10.0.0.0/24 -t completo")
        sys.exit(1)
    
    scanner = Nscan()
    scanner.main()

if __name__ == "__main__":
    main()