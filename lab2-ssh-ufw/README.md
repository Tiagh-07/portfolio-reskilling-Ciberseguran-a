# Laboratório Avaliativo 2 — Gestão Segura de Acessos Remotos SSH em Linux

## Resumo

Antes do laboratório, o servidor SSH aceitava palavras-passe, deixava 6 tentativas por ligação e aceitava o login do root por chave. Criei um par de chaves Ed25519 para o utilizador analista, instalei a chave pública no servidor e só depois desliguei as palavras-passe. Escrevi um regulamento endurecido, o ficheiro 00-hardening.conf, que proíbe o root, permite só o analista, aceita só chaves e reduz as tentativas e o tempo de login. Por fim ativei o UFW com negação por defeito e ufw limit na porta 22, e demonstrei que um robô que insiste é bloqueado.

## Prova 1 — Chave pública e impressão digital

Criação do par de chaves e permissões:

```text
$ ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -N "" -C "analista-lab2"
$ ls -l ~/.ssh/id_ed25519*
-rw------- 1 root root 399 Nov 28 15:04 /root/.ssh/id_ed25519
-rw-r--r-- 1 root root  95 Nov 28 15:04 /root/.ssh/id_ed25519.pub
```

A fechadura e a impressão digital:

```text
$ cat ~/.ssh/id_ed25519.pub
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA+ky1h6Ut90sk2v/cDpKjoWEzuZE/MjBxH66zIbRKwt analista-lab2

$ ssh-keygen -lf ~/.ssh/id_ed25519.pub
256 SHA256:YLAjEdFKgV6J0nx3kohDzr6Fv5N7GeY72jxkqOP9mU0 analista-lab2 (ED25519)
```

Leitura:

O ficheiro id_ed25519.pub é a fechadura, ou seja, a chave pública: pode ser lida por todos, com permissões -rw-r--r--, e é o que se instala no servidor. O ficheiro id_ed25519 é a chave privada: só o dono a pode ler e escrever, com permissões -rw-------, e nunca sai do portátil nem vai para o GitHub. A impressão digital, que começa por SHA256:, é um resumo curto que identifica a chave sem a mostrar inteira.

## Prova 2 — Entrada com a chave

Instalação da fechadura, que foi a última vez que se escreveu a palavra-passe, e entrada só com a chave:

```text
$ visitante ssh-copy-id -i ~/.ssh/id_ed25519.pub analista@10.10.10.1
Number of key(s) added: 1

$ visitante ssh -i ~/.ssh/id_ed25519 analista@10.10.10.1 whoami
analista

$ ls -la /home/analista/.ssh
total 12
drwx------ 2 analista analista 4096 Nov 28 15:05 .
drwxr-x--- 4 analista analista 4096 Nov 28 15:05 ..
-rw------- 1 analista analista   95 Nov 28 15:05 authorized_keys
```

Leitura:

A entrada já não pediu palavra-passe: o servidor reconheceu a chave. A pasta .ssh tem drwx------, e o authorized_keys tem -rw-------. Só o dono pode mexer porque quem puder escrever no authorized_keys consegue instalar a sua própria fechadura e entrar na conta do analista. Por isso o sshd desconfia de permissões muito abertas.

## Prova 3 — O regulamento em vigor

Antes, com o regulamento por defeito:

```text
$ sshd -T | grep -E '^(passwordauth|permitroot|maxauth)'
maxauthtries 6
permitrootlogin without-password
passwordauthentication yes
```

Validação e regulamento afixado, com o ficheiro 00-hardening.conf nesta pasta:

```text
$ sshd -t && echo "Regulamento sem erros"
Regulamento sem erros

$ systemctl restart ssh
$ sshd -T | grep -E '^(passwordauth|permitroot|pubkeyauthe|allowus|maxauth|logingr)'
logingracetime 30
maxauthtries 3
permitrootlogin no
pubkeyauthentication yes
passwordauthentication no
allowusers analista
```

Leitura de cada linha:

- LoginGraceTime 30: quem liga tem 30 segundos para se autenticar, senão é desligado.
- MaxAuthTries 3: cada ligação pode falhar no máximo 3 vezes; antes eram 6.
- PermitRootLogin no: o dono do prédio, o root, deixa de poder entrar pela porta de serviço.
- PubkeyAuthentication yes: liga a entrada por chave pública.
- PasswordAuthentication no: acabaram os códigos no teclado; só se entra com chave.
- AllowUsers analista: só o analista pode usar a porta de serviço.

## Prova 4 — Três visitas à porta de serviço

```text
$ visitante ssh -o PubkeyAuthentication=no analista@10.10.10.1
analista@10.10.10.1: Permission denied (publickey).

$ visitante ssh root@10.10.10.1
root@10.10.10.1: Permission denied (publickey).

$ visitante ssh -i ~/.ssh/id_ed25519 analista@10.10.10.1 whoami
analista
```

Leitura:

A 1.ª visita, sem chave, foi recusada porque já não há palavras-passe. A 2.ª, com o root, foi recusada porque o root está proibido. A 3.ª, do analista com a chave, foi aceite. O publickey no fim das mensagens de recusa diz que o único método que o servidor ainda aceita é a chave pública; palavra-passe já nem é oferecida.

## Prova 5 — O porteiro desconfiado, UFW

```text
$ ufw default deny incoming
Default incoming policy changed to 'deny'

$ ufw default allow outgoing
Default outgoing policy changed to 'allow'

$ ufw limit 22/tcp
Rules updated
Rules updated (v6)

$ ufw enable
Firewall is active and enabled on system startup

$ ufw status verbose
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     LIMIT IN    Anywhere
22/tcp (v6)                LIMIT IN    Anywhere (v6)
```

Confirmação de que o analista continua a entrar:

```text
$ visitante ssh -i ~/.ssh/id_ed25519 analista@10.10.10.1 whoami
analista
```

Leitura:

Tudo o que entra é recusado e tudo o que sai é permitido. A única exceção é a porta 22, com limit: o porteiro deixa entrar, mas desconfia de quem insiste, ou seja, 6 ou mais ligações em 30 segundos. A porta 22 foi posta na lista antes do ufw enable para não ficarmos trancados fora.

## Prova 6 — O robô que insiste, 8 ligações seguidas

```text
$ for i in 1 2 3 4 5 6 7 8
> do
> visitante ssh -i ~/.ssh/id_ed25519 analista@10.10.10.1 true
> echo "tentativa $i"
> done
tentativa 1
tentativa 2
tentativa 3
tentativa 4
tentativa 5
ssh: connect to host 10.10.10.1 port 22: Connection refused
tentativa 6
ssh: connect to host 10.10.10.1 port 22: Connection refused
tentativa 7
ssh: connect to host 10.10.10.1 port 22: Connection refused
tentativa 8

$ dmesg | grep "UFW LIMIT" | tail -2
[  637.922223] [UFW LIMIT BLOCK] IN=veth-casa OUT= MAC=52:4a:13:28:1d:37:76:d4:c7:be:e0:ba:08:00 SRC=10.10.10.2 DST=10.10.10.1 LEN=60 TOS=0x10 PREC=0x00 TTL=64 ID=2477 DF PROTO=TCP SPT=35266 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0
[  637.932166] [UFW LIMIT BLOCK] IN=veth-casa OUT= MAC=52:4a:13:28:1d:37:76:d4:c7:be:e0:ba:08:00 SRC=10.10.10.2 DST=10.10.10.1 LEN=60 TOS=0x10 PREC=0x00 TTL=64 ID=3012 DF PROTO=TCP SPT=35272 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0
```

Leitura:

As 5 primeiras ligações passaram; a partir da 6.ª o porteiro recusou, com a mensagem Connection refused, o que é coerente com a regra de 6 ligações em 30 segundos. O registo [UFW LIMIT BLOCK] mostra que a ligação bloqueada entrou pela interface veth-casa e que o IP de origem registado é SRC=10.10.10.2, o visitante, com destino DST=10.10.10.1 em DPT=22. É o rasto que o administrador pode usar para ver quem anda a insistir.

## Reflexão

Pergunta 1: Porque é que uma palavra-passe no SSH é mais arriscada do que um par de chaves?

Uma palavra-passe pode ser adivinhada por força bruta, como um ladrão que experimenta códigos, reutilizada noutros sítios, roubada por engano ou vista por alguém. Num par de chaves, o segredo é longo e aleatório e nunca viaja pela rede: o servidor só guarda a fechadura, a chave pública, que sozinha não abre nada.

Pergunta 2: Qual das duas chaves pode ser partilhada, e qual nunca pode sair do portátil? Porquê?

A chave pública, id_ed25519.pub, pode ser partilhada, porque é só a fechadura. A chave privada, id_ed25519, nunca pode sair do portátil: quem a tiver consegue entrar como o analista em todos os servidores que tenham a fechadura correspondente.

Pergunta 3: Porque é que testámos a entrada com a chave antes de desligar a palavra-passe?

Para não ficarmos trancados fora. Se a chave não funcionasse e a palavra-passe já estivesse desligada, deixaria de haver qualquer forma de entrar. Primeiro pomos a chave a funcionar e só depois fechamos a porta velha.

Pergunta 4: O que acontece se um atacante roubar o portátil do analista? O que deveria o administrador fazer no servidor?

O atacante fica com a chave privada e, como neste laboratório ela não tem frase-passe, consegue entrar no servidor como analista. O administrador deve apagar do authorized_keys a linha dessa chave, o que revoga a fechadura, criar um par novo para o analista, rever os registos de acesso para ver se alguém entrou, e passar a proteger as chaves privadas com frase-passe.
