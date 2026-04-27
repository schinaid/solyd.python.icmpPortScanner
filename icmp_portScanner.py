import socket
import time
import struct
import random
import argparse
import ipaddress
from threading import Thread

class ICMPScanner:
    '''
    Classe principal para realizar varredura de rede utilizando pacotes ICMP (Ping Scan).
    
    Atributos:
        target (str): Rede ou IP alvo em formato CIDR (ex: 192.168.0.0/24).
        speed (float): Tempo de espera entre o envio de cada pacote (segundos).
        log_file (str): Caminho do arquivo onde os resultados serão salvos.
        responses (list): Lista que armazena os IPs que responderam ao scan.
        is_running (bool): Flag de controle para as threads de envio e escuta.
        network (ipaddress.IPv4Network): Objeto que gerencia a lista de IPs da rede.
    '''

    def __init__(self, target, speed=0.001, log_file='results.txt'):
        '''
        Inicializa o scanner com as configurações base.

        Args:
            target (str): O IP ou CIDR da rede (ex: '10.0.0.0/24').
            speed (float): Delay entre envios. Menor valor aumenta a velocidade.
            log_file (str): Nome do arquivo de saída.
        '''
        self.target = target
        self.wait = speed
        self.log_file = log_file
        self.responses = []
        self.is_running = True
        self.network = ipaddress.ip_network(self.target, strict=False)

    @staticmethod
    def calculate_checksum(source_string):
        '''
        Calcula o Checksum da Internet (RFC 1071) para o cabeçalho ICMP.

        Args:
            source_string (bytes): O conteúdo binário do pacote (header + data).

        Returns:
            int: Valor do checksum de 16 bits formatado para o pacote.
        '''
        count_to = (len(source_string) // 2) * 2
        sum_val = 0
        count = 0
        while count < count_to:
            this_val = source_string[count + 1] * 256 + source_string[count]
            sum_val += this_val
            sum_val &= 0xffffffff
            count += 2
        if count_to < len(source_string):
            sum_val += source_string[len(source_string) - 1]
            sum_val &= 0xffffffff
        sum_val = (sum_val >> 16) + (sum_val & 0xffff)
        sum_val += (sum_val >> 16)
        answer = ~sum_val & 0xffff
        return answer >> 8 | (answer << 8 & 0xff00)

    def create_packet(self, packet_id):
        '''
        Monta um pacote ICMP Echo Request binário.

        Args:
            packet_id (int): Identificador único do pacote (16 bits).

        Returns:
            bytes: Pacote ICMP completo pronto para envio.
        '''
        # Header: Type (8), Code (0), Checksum (0), ID (packet_id), Sequence (1)
        header = struct.pack('bbHHh', 8, 0, 0, packet_id, 1)
        data = 192 * b'Q'  # Payload de 192 bytes
        chksum = self.calculate_checksum(header + data)
        # Remonta o header com o checksum correto
        header = struct.pack('bbHHh', 8, 0, socket.htons(chksum), packet_id, 1)
        return header + data

    def listener(self):
        '''
        Método executado em thread para capturar pacotes ICMP Echo Reply.
        Filtra pacotes que pertencem à rede alvo e evita duplicatas.

        Entrada:
            Nenhuma (utiliza atributos da instância).
        
        Saída:
            Alimenta a lista self.responses com IPs encontrados.
        '''
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
                s.bind(('', 1))
                s.settimeout(2.0) # Timeout para não travar o loop ao encerrar
                print(f"[*] Escutando respostas em {self.target}...")
                while self.is_running:
                    try:
                        packet, addr = s.recvfrom(1024)
                        ip_addr = addr[0]
                        # Verifica se o IP já foi pego e se faz parte do range alvo
                        if ip_addr not in self.responses and ipaddress.ip_address(ip_addr) in self.network:
                            self.responses.append(ip_addr)
                            print(f"[+] Host Ativo: {ip_addr}")
                    except socket.timeout:
                        continue
        except PermissionError:
            print("[!] Erro: Privilégios de ROOT/Administrador necessários para sockets RAW.")
            self.is_running = False

    def sender(self):
        '''
        Método executado em thread para disparar pacotes para todos os IPs da rede.

        Entrada:
            Percorre self.network e envia pacotes via RAW socket.
        
        Saída:
            Finaliza definindo self.is_running como False após o timeout.
        '''
        print(f"[*] Iniciando envio de pacotes: {time.strftime('%H:%M:%S')}")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
                for ip in self.network:
                    if not self.is_running: break
                    p_id = random.randint(1, 65535)
                    packet = self.create_packet(p_id)
                    s.sendto(packet, (str(ip), 1))
                    time.sleep(self.wait) # Controla a velocidade/banda
        except Exception as e:
            print(f"[!] Erro crítico no envio: {e}")

        # Aguarda 2 segundos extras para capturar as últimas respostas que voltarem
        time.sleep(2)
        self.is_running = False
        self.save_results()

    def save_results(self):
        '''
        Ordena e salva os IPs encontrados em um arquivo de texto.

        Args:
            Baseia-se em self.responses (lista de IPs) e self.log_file (string).
        '''
        try:
            with open(self.log_file, 'w') as f:
                # Ordena os IPs numericamente antes de salvar
                sorted_ips = sorted(self.responses, key=lambda ip: ipaddress.ip_address(ip))
                for host in sorted_ips:
                    f.write(f"{host}\n")
            print(f"[*] Scan finalizado. {len(self.responses)} hosts encontrados.")
            print(f"[*] Resultados gravados em: {self.log_file}")
        except IOError as e:
            print(f"[!] Erro ao salvar arquivo: {e}")

    def run(self):
        '''
        Orquestra a execução do scanner iniciando as threads de escuta e envio.
        '''
        t_listen = Thread(target=self.listener)
        t_send = Thread(target=self.sender)
        
        t_listen.start()
        time.sleep(0.2) # Delay de segurança para garantir o bind do socket
        t_send.start()
        
        t_send.join()
        t_listen.join()

# --- Interface de Linha de Comando ---

if __name__ == "__main__":
    # Configuração do parser de argumentos para o terminal
    parser = argparse.ArgumentParser(
        description="PortScanner ICMP Schinaid se baseando nas aulas da solyd - Host Discovery",
        epilog="Exemplo: sudo python3 icmp_portScanner.py 192.168.1.0/24 --speed 0.005 --output kali.txt"
    )
    
    parser.add_argument("target", help="Alvo (IP único ou rede CIDR, ex: 10.0.0.0/24)")
    parser.add_argument("-s", "--speed", type=float, default=0.001, 
                        help="Velocidade: Intervalo em segundos entre pacotes (padrão: 0.001)")
    parser.add_argument("-o", "--output", default="log_scan.txt", 
                        help="Arquivo para salvar os IPs encontrados (padrão: log_scan.txt)")

    args = parser.parse_args()

    # Instanciação da classe
    scanner = ICMPScanner(
        target=args.target, 
        speed=args.speed, 
        log_file=args.output
    )
    
    # Início do processo
    scanner.run()
