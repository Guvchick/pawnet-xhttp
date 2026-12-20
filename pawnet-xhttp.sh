#!/usr/bin/env bash
# Ubuntu 24.04, Docker Engine, Remnanode host network
set -Eeuo pipefail
export LC_ALL=C
die(){ echo "Ошибка — $*" >&2; exit 1; }
action=${1:-help}
d=${2:-best-se-cats.pawnet.ink}
p=${3:-8443}
b=${4:-10001}
if [[ $action == help ]]; then
 echo "bash pawnet-xhttp.sh inbound|plan|install|check|renew|remove DOMAIN [8443] [10001]"
 exit 0
fi
[[ $d =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ && ${#d} -le 200 ]] || die 'Проверь домен'
for n in "$p" "$b"; do
 [[ $n =~ ^[1-9][0-9]{0,4}$ ]] && (( n <= 65535 )) || die 'Проверь порт'
done
(( b >= 1024 && p != b && p != 80 )) || die 'Нужны разные порты, внутренний от 1024. Порт 80 оставлен ACME'
tag="xhttp-${d//./-}-$b"
name="pwx-$d-$p"
dir="/opt/$name"
ssl=/opt/remnanode/ssl
cron="/etc/cron.d/${name//./_}"
image=nginx:stable-alpine
inbound(){
cat <<JSON
{
  "tag": "$tag",
  "listen": "127.0.0.1",
  "port": $b,
  "protocol": "vless",
  "settings": {"clients": [], "decryption": "none"},
  "sniffing": {"enabled": true, "routeOnly": true, "destOverride": ["http","tls","quic"]},
  "streamSettings": {
    "network": "xhttp", "security": "none",
    "xhttpSettings": {"path": "/api/stream/", "mode": "packet-up"}
  }
}
JSON
}
host(){
 echo "Remnawave Host — $tag"
 echo "Address / Host / SNI = $d    Port = $p    Security = TLS"
 echo 'XHTTP /api/stream/   packet-up   h2   chrome   Flow пустой   allowInsecure=false'
}
case "$action" in
 inbound) inbound; exit;;
 plan|install|check|renew|remove) ;;
 *) die 'Неизвестный режим. Запусти help';;
esac
(( EUID == 0 )) || die 'Запусти под root'
umask 077
exec 9>/run/pawnet-xhttp.lock
flock -n 9 || die 'Уже идёт установка или обновление'
owned(){
 [[ -f $dir/owner && $(cat "$dir/owner") == "$name $b" ]] || die "Проверь каталог $dir и порты"
}
container(){
 docker inspect -f '{{index .Config.Labels "pawnet.owner"}}' "$name" 2>/dev/null
}
verify(){
 local url="https://$d:$p" headers
 local opts=(--noproxy '*' --resolve "$d:$p:127.0.0.1" --max-time 7 -sS --http2)
 curl "${opts[@]}" -fI "$url/" | grep -iE '^HTTP|^server:'
 headers=$(curl "${opts[@]}" -D - -o /dev/null "$url/api/stream/")
 echo "$headers" | head -n 1
 grep -qi '^x-padding:' <<<"$headers" || die "Нет X-Padding. Проверь docker logs --tail 20 $name и порт $b"
 echo 'Локальная проверка пройдена. Проверь авторизацию через клиент.'
 host
}
certs(){
 local c k
 for c in "$ssl/$d.fullchain.pem" "$ssl/fullchain.pem"; do
  k="$ssl/$d.key"
  [[ $c != "$ssl/fullchain.pem" ]] || k="$ssl/privkey.key"
  [[ -s $c && -s $k ]] || continue
  openssl x509 -in "$c" -noout -checkend 0 >/dev/null || continue
  openssl x509 -in "$c" -noout -checkhost "$d" | grep -q 'does match' || continue
  openssl pkey -in "$k" -passin pass: -pubout 2>/dev/null | cmp -s - <(openssl x509 -in "$c" -pubkey -noout) || continue
  cert=$c; key=$k; return 0
 done
 die "Нет действующей пары для $d в $ssl. См. раздел ACME."
}
copycert(){
 install -m 600 "$cert" "$dir/tls/cert.new"
 install -m 600 "$key" "$dir/tls/key.new"
 mv "$dir/tls/cert.new" "$dir/tls/cert.pem"
 mv "$dir/tls/key.new" "$dir/tls/key.pem"
}
case "$action" in
 remove)
  owned
  [[ $(container) == "$name" ]] || die 'Не подтверждён владелец контейнера'
  rm -f "$cron"
  docker rm -f "$name"
  rm -f "$dir/tls/key.pem" "$dir/tls/cert.pem"
  mv "$dir" "$dir.removed.$(date +%s)"
  echo 'Nginx удалён. Исходные сертификаты и Remnawave сохранены.'; exit;;
 check) owned; docker exec "$name" nginx -t; verify; exit;;
 renew)
  owned; [[ $(container) == "$name" ]] || die 'Контейнер не найден'
  certs
  hash=$(sha256sum "$cert" "$key")
  if [[ ! -f $dir/applied || $(cat "$dir/applied") != "$hash" ]]; then
   copycert
   docker exec "$name" nginx -t
   docker exec "$name" nginx -s reload
   echo "$hash" > "$dir/applied"
  fi
  exit;;
esac
if [[ -e $dir ]]; then
 owned
 [[ $(container) == "$name" ]] || die "Каталог уже есть. Проверь $dir и docker ps -a"
 verify; exit
fi
[[ ! -e $cron ]] || die "Уже есть $cron"
docker info >/dev/null
[[ $(docker inspect -f '{{.HostConfig.NetworkMode}}' remnanode) == host ]] || die 'Нужен remnanode с network_mode host'
if docker inspect "$name" &>/dev/null; then die 'Имя контейнера занято'; fi
echo "IPv4 для $d"
getent ahostsv4 "$d" | awk '{print $1}' | sort -u || die 'Нет A-записи'
ip -br -4 addr
[[ -z $(ss -H -lnt "sport = :$p") ]] || die "TCP $p занят, выбери другой внешний порт"
listeners=$(ss -H -lntp "sport = :$b")
if [[ -n $listeners ]]; then
 [[ $listeners == *"127.0.0.1:$b "* && $listeners =~ rw-core|xray ]] || die "Порт $b занят другим сервисом или открыт наружу"
 echo "$listeners"
 echo "Убедись, что это именно $tag"
elif [[ $action == install ]]; then
 die "Сначала активируй $tag в ноде. Нет 127.0.0.1:$b"
fi
certs
echo "Сертификат $cert"
host
[[ $action == install ]] || exit 0
systemctl is-active --quiet cron || die 'Нужна служба cron для обновления TLS'
docker pull "$image"
mkdir -m 700 "$dir"
rollback(){
 status=$?
 if (( status != 0 )); then
  if [[ $(container) == "$name" ]]; then docker rm -f "$name" || true; fi
  rm -f "$dir/tls/key.pem" "$dir/tls/key.new"
  mv "$dir" "$dir.failed.$(date +%s)"
 fi
}
trap rollback EXIT
mkdir "$dir/tls"
echo "$name $b" > "$dir/owner"
install -m 700 "$0" "$dir/manage.sh"
copycert
cat > "$dir/default.conf" <<NGINX
server {
    listen $p ssl;
    http2 on;
    server_name $d;
    ssl_certificate /etc/pawnet/cert.pem;
    ssl_certificate_key /etc/pawnet/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    location ^~ /api/stream/ {
        proxy_pass http://127.0.0.1:$b;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header Connection "";
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_cache off;
        client_max_body_size 10m;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        gzip off;
        access_log off;
    }
    location = / {
        default_type text/html;
        return 200 '<!doctype html><meta charset="utf-8"><title>Pawnet Cloud</title><h1>Pawnet Cloud</h1>';
    }
    location / { return 404; }
}
NGINX
mounts=(-v "$dir/default.conf:/etc/nginx/conf.d/default.conf:ro" -v "$dir/tls:/etc/pawnet:ro")
docker run --rm --network none "${mounts[@]}" "$image" nginx -t
docker run -d --name "$name" --label "pawnet.owner=$name" --network host --restart unless-stopped \
 --log-opt max-size=10m --log-opt max-file=3 "${mounts[@]}" "$image"
sleep 2
verify
echo "17 * * * * root /bin/bash $dir/manage.sh renew $d $p $b >> $dir/renew.log 2>&1" > "$cron"
chmod 644 "$cron"
trap - EXIT
echo "Готово. Каталог $dir"
