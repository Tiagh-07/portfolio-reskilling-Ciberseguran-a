# Lab 3 — Desafio Integrador: Investigação de Incidente Linux (Mini-CTF)

## Resumo executivo

O servidor investigado sofreu uma tentativa de ataque por SSH, com várias tentativas de login falhadas vindas do mesmo endereço externo contra as contas `root`, `admin` e `support`. Pouco depois, foi criada no sistema uma conta nova, `xerxes`, que recebeu de imediato privilégios de administrador. Encontrámos ainda, no histórico de comandos do administrador, sinais de que alguém alterou a configuração de segurança do SSH e apagou as regras de rotação de logs, o que pode ter comprometido o registo de eventos mais antigos. Não há prova direta nos registos atuais de que a força bruta tenha tido sucesso, mas a criação da conta `xerxes` no mesmo dia é um forte indício de comprometimento. Recomenda-se bloquear o IP identificado, remover a conta `xerxes` dos privilégios de administrador e reforçar a autenticação SSH com chaves, substituindo a password.

## Provas

### Tarefa 2, pergunta 1

```bash
cat /var/log/syslog | grep -i timesyncd
```
```
systemd-timesyncd[275]: Contacted time server 185.125.190.58:123 (ntp.ubuntu.com).
```

Leitura: o VM sincronizou o relógio com o servidor NTP público ntp.ubuntu.com.

Livro: /var/log/syslog   Hora: 2025-08-13T13:42:17 UTC

### Tarefa 2, pergunta 2

```bash
cat /var/log/syslog | grep -i yama
```
```
kernel: Yama: becoming mindful.
```

Leitura: no arranque, o kernel ativou o módulo de segurança Yama, que restringe o uso de ptrace entre processos.

Livro: /var/log/syslog   Hora: 2025-08-13T13:41:48 UTC

### Tarefa 3, pergunta 1

```bash
cat /var/log/auth.log | grep -E "Failed password" | grep -oE "from [0-9.]+" | sort | uniq -c | sort -rn
```
```
6 from 10.14.94.82
```

Leitura: o IP 10.14.94.82 falhou o login por password seis vezes. Ao detalhar essas tentativas, percebe-se que foram feitas contra três contas diferentes, root, admin e support, o que é típico de um ataque de força bruta e não de um utilizador legítimo que se enganou na password.

```bash
cat /var/log/auth.log | grep "Failed password" | grep "10.14.94.82"
```
```
2025-08-13T15:56:18.903048+00:00 thm-vm sshd[1176]: Failed password for root from 10.14.94.82 port 57696 ssh2
2025-08-13T15:56:31.754409+00:00 thm-vm sshd[1192]: Failed password for invalid user admin from 10.14.94.82 port 57697 ssh2
2025-08-13T15:56:36.311951+00:00 thm-vm sshd[1192]: Failed password for invalid user admin from 10.14.94.82 port 57697 ssh2
2025-08-13T15:56:47.119851+00:00 thm-vm sshd[1194]: Failed password for invalid user support from 10.14.94.82 port 57698 ssh2
2025-08-13T15:56:51.194083+00:00 thm-vm sshd[1194]: Failed password for invalid user support from 10.14.94.82 port 57698 ssh2
2025-08-13T15:57:01.783976+00:00 thm-vm sshd[1196]: Failed password for root from 10.14.94.82 port 57700 ssh2
```

Livro: /var/log/auth.log   Hora: entre 2025-08-13T15:56:18 e 15:57:01 UTC

### Tarefa 3, pergunta 2

```bash
cat /var/log/auth.log | grep -E "useradd|usermod"
```
```
2025-08-13T18:04:10.580438+00:00 thm-vm useradd[1451]: new group: name=xerxes, GID=1001
2025-08-13T18:04:10.580683+00:00 thm-vm useradd[1451]: new user: name=xerxes, UID=1001, GID=1001, home=/home/xerxes, shell=/bin/sh, from=/dev/pts/1
2025-08-13T18:04:29.425939+00:00 thm-vm usermod[1458]: add 'xerxes' to group 'sudo'
2025-08-13T18:04:29.426146+00:00 thm-vm usermod[1458]: add 'xerxes' to shadow group 'sudo'
```

Leitura: a conta xerxes foi criada e, cerca de vinte segundos depois, já tinha sido adicionada ao grupo sudo, ficando com privilégios de administrador. Este intervalo muito curto entre a criação e a elevação de privilégios não é comportamento normal de um processo de onboarding.

Livro: /var/log/auth.log   Hora: 2025-08-13T18:04:10 a 18:04:29 UTC

### Tarefa 4, pergunta 1

```bash
cat /var/log/dpkg.log | grep -i unzip
```
```
2025-08-12 16:41:24 install unzip:amd64 <none> 6.0-28ubuntu4.1
2025-08-12 16:41:25 status installed unzip:amd64 6.0-28ubuntu4.1
```

Leitura: o pacote unzip foi instalado no dia anterior ao ataque, na versão 6.0-28ubuntu4.1.

Livro: /var/log/dpkg.log   Hora: 2025-08-12 16:41:24

### Tarefa 4, pergunta 2

```bash
find / -name ".bash_history" 2>/dev/null
cat /root/.bash_history
```
```
echo "THM{note_to_remember}" >> notes.txt
```

Leitura: a flag estava guardada no histórico de comandos do root, dentro de um comando que a escrevia num ficheiro de notas.

Livro: /root/.bash_history

## Mapa da máquina

```bash
ss -tulnp
```
```
udp   UNCONN 0  0  127.0.0.54:53    0.0.0.0:*  users:(("systemd-resolve",pid=265,fd=16))
udp   UNCONN 0  0  127.0.0.53%lo:53 0.0.0.0:*  users:(("systemd-resolve",pid=265,fd=14))
udp   UNCONN 0  0  10.129.190.160%ens5:68 0.0.0.0:* users:(("systemd-network",pid=550,fd=21))
udp   UNCONN 0  0  *:39657          *:*
tcp   LISTEN 0  4096 127.0.0.53%lo:53  0.0.0.0:* users:(("systemd-resolve",pid=265,fd=15))
tcp   LISTEN 0  4096 127.0.0.54:53     0.0.0.0:* users:(("systemd-resolve",pid=265,fd=17))
tcp   LISTEN 0  4096 *:22              *:*       users:(("sshd",pid=1097,fd=3),("systemd",pid=1,fd=200))
```

A única porta aberta para fora é a 22 (SSH), que é também a porta por onde o atacante tentou entrar com a força bruta. As restantes são serviços locais de DNS e de rede. Vale a pena notar a porta UDP 39657: ao contrário de todas as outras linhas, não tem nenhum processo associado em `users:(...)`, o que é invulgar e merece ser investigado como possível vestígio de um processo que já terminou ou que se escondeu.

## IoCs

| Tipo | Valor | Onde foi encontrado | Porque é suspeito |
|---|---|---|---|
| IP | 10.14.94.82 | /var/log/auth.log | Seis tentativas de password falhadas contra três contas diferentes em menos de um minuto, típico de força bruta |
| Conta | xerxes | /var/log/auth.log | Criada e colocada no grupo sudo vinte segundos depois, no mesmo dia da força bruta |
| Porta de rede | UDP 39657 | ss -tulnp | Aberta sem processo associado, ao contrário das restantes portas do sistema |
| Comando no histórico | rm * em /etc/logrotate.d/ | /root/.bash_history | Apaga as regras de rotação de logs, o que pode reduzir o histórico disponível para investigação |
| Comando no histórico | edição de /etc/ssh/sshd_config | /root/.bash_history | Alteração da configuração do SSH feita a partir da mesma sessão que investigou o incidente |

## Linha temporal

| Hora (UTC) | IP | O que aconteceu | Livro |
|---|---|---|---|
| 2025-08-13 15:56:18 a 15:57:01 | 10.14.94.82 | Seis tentativas falhadas de login SSH contra root, admin e support | /var/log/auth.log |
| 2025-08-13 18:04:10 | — | Criação da conta xerxes | /var/log/auth.log |
| 2025-08-13 18:04:29 | — | xerxes adicionado ao grupo sudo | /var/log/auth.log |
| sem hora exata | — | Edição do sshd_config, instalação de zip/unzip, alteração de regras do auditd e remoção das regras de logrotate | /root/.bash_history e /home/ubuntu/.bash_history |

Não foi encontrada, nos registos disponíveis, uma entrada de login aceite vinda do IP 10.14.94.82. A força bruta registada parece não ter tido sucesso diretamente, o que levanta a hipótese de o atacante ter entrado por outro caminho, ou de essa entrada ter sido apagada junto com as regras de rotação de logs encontradas no histórico do root.

## Plano de resposta

| IoC | O que fazer | Comando | Sessão do módulo |
|---|---|---|---|
| IP 10.14.94.82 | Bloquear o IP na firewall | `sudo ufw deny from 10.14.94.82` | Sessão 5, SSH e UFW |
| Conta xerxes | Remover do grupo sudo e desativar a conta até se confirmar se é legítima | `sudo deluser xerxes sudo` e `sudo usermod -L xerxes` | Sessão 5, SSH e UFW |
| Login SSH por password | Desativar a autenticação por password e exigir apenas chave pública | editar /etc/ssh/sshd_config, `PasswordAuthentication no`, e `sudo systemctl restart sshd` | Sessão 5, SSH e UFW |
| Regras de logrotate apagadas | Reinstalar a configuração por omissão do logrotate | `sudo apt install --reinstall logrotate` | Sessão 3, Forense |
| auditd alterado | Rever as regras atuais e reiniciar o serviço com a configuração correta | `sudo auditctl -l` e `sudo systemctl restart auditd` | Sessão 6, Auditd |

## Reflexão

Se o auth.log tivesse sido apagado, ainda haveria sinais noutros sítios. O syslog regista eventos do sistema que muitas vezes coincidem no tempo com o que acontece no auth.log, e o histórico de comandos mostra as ações feitas por quem teve acesso à máquina. Para que estes registos não se perdessem, teria ajudado configurar o envio dos logs para um servidor remoto antes do ataque, de forma a existir sempre uma cópia fora do alcance de quem conseguisse entrar no sistema.

Das medidas estudadas neste módulo, a que teria impedido este ataque mais cedo é a autenticação SSH por chave em vez de password. Sem a possibilidade de tentar passwords repetidamente, a força bruta contra root, admin e support nunca teria sido viável, o que corta o caminho mais provável de entrada no sistema.
