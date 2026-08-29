# Plan: proteger y mejorar la red de casa

Documento de decisiones. Cada punto dice **qué hacer**, **por qué** y **cómo
verificar** que quedó hecho con `netaudit`.

---

## 1. Qué puede hacer tu ISP, en concreto

Tu desconfianza tiene una base técnica, y conviene precisarla para no gastar
esfuerzo en el lugar equivocado. Con el equipo que te instaló en casa, un ISP
puede hacer estas cosas **sin pedirte permiso ni avisarte**:

1. **Ver y alterar tu DNS.** Es el resolver por defecto de todos tus
   dispositivos. Ve cada dominio que visitas y puede cambiar la respuesta.
2. **Administrar el router remotamente vía TR-069/CWMP** (puerto 7547): cambiar
   configuración, leer la lista de dispositivos conectados, actualizar el
   firmware. Es una capacidad instalada de fábrica, no una sospecha. Ha sido
   además explotada en masa por terceros — la oleada de 2016 contra routers
   Speedport dejó a cientos de miles de clientes sin servicio a través
   justamente del 7547.
3. **Conocer tu topología**: qué aparatos tienes, cuándo estás en casa.
4. **Gestionar las colas de tráfico** aguas arriba, donde tú no mandas: es la
   causa del bufferbloat.

Lo que **no** puede hacer con normalidad: leer el contenido de tu tráfico HTTPS
(sin instalar un certificado en tus equipos, cosa que notarías).

La conclusión operativa es simple: **el problema no es que el ISP te espíe el
contenido; es que controla el equipo que manda en tu casa.** Todo el plan que
sigue va en una sola dirección — recuperar ese control.

---

## 2. La decisión de fondo: tu router, no el suyo

**Pon un router propio detrás del equipo del ISP, y deja el del ISP en modo
bridge** (o, si no lo permite, como módem con su WiFi apagado y tu router en su
DMZ).

Por qué esto y no otra cosa:

- TR-069 sigue existiendo, pero solo alcanza al equipo del ISP. Tu LAN, tu WiFi,
  tu DNS y tus reglas quedan del otro lado.
- Es el requisito para casi todo lo demás: SQM/CAKE contra el bufferbloat, DNS
  cifrado para toda la casa, VLANs, WireGuard. Los routers de ISP rara vez
  soportan alguna de las cuatro.
- Deja de depender de que el firmware del ISP se actualice.

Opciones razonables: cualquier equipo con **OpenWrt** (un x86 pequeño o un
router compatible), MikroTik, o Ubiquiti. El criterio real no es la marca sino:
soporte de SQM/CAKE, DNS cifrado, VLANs y actualizaciones que tú controlas.

Si no vas a hacer este cambio, el resto sigue valiendo — pero con un techo:
estarás endureciendo una casa cuya llave maestra la tiene otro.

---

## 3. Plan por niveles

### Nivel 0 — hoy, sin gastar nada (30 minutos)

| Acción | Por qué |
|---|---|
| Cambiar la contraseña de administrador del router | La de fábrica suele estar impresa en la etiqueta y en internet. |
| Pasar a **WPA3**, o WPA2-AES si algún equipo viejo no soporta WPA3 | Nunca WEP ni TKIP. |
| Passphrase de **5+ palabras al azar** | En WPA2 el ataque es offline y sin límite de intentos: solo la longitud te protege. |
| **Apagar WPS** | Su PIN de 8 dígitos se rompe por fuerza bruta en horas. |
| **Apagar UPnP** | Permite a cualquier aparato de la casa abrirse puertos solo. |
| Apagar la administración remota desde WAN | Superficie de ataque desde internet, a cambio de nada. |
| Activar la **red de invitados** con aislamiento de clientes | Para visitas y para todo IoT que no controles. |
| Fijar el canal 2.4 GHz que recomiende `netaudit`, ancho **20 MHz** | En 2.4 GHz, 40 MHz duplica la interferencia por una ganancia que casi nunca se materializa. |
| Actualizar el firmware | |

**Verificar:** `python3 -m netaudit run` — deben desaparecer los hallazgos
`wifi.weak_crypto`, `wan.upnp_enabled` y `wifi.channel`.

### Nivel 1 — un fin de semana

**DNS cifrado para toda la casa, configurado en el router.** No en cada
dispositivo: hacerlo por equipo deja fuera justo a los aparatos que menos
controlas (la TV, los IoT, el ESP32 de la Fase 3 de este proyecto). En el router
la política es una sola y no se puede eludir.

- En OpenWrt: `dnsmasq` + `stubby` (DoT) o `https-dns-proxy` (DoH).
- Resolvers que validan DNSSEC: Cloudflare `1.1.1.1`, Quad9 `9.9.9.9`.
- Bloquea el puerto 53 saliente para todo lo que no sea tu propio resolver: así
  los dispositivos que traen el DNS hardcodeado (bastantes IoT lo hacen) no
  pueden saltarse tu política.

**SQM/CAKE contra el bufferbloat**, al 90% de la velocidad que midió `netaudit`
en subida y bajada. Pierdes ~10% de velocidad de pico y ganas que la casa siga
siendo usable mientras alguien descarga.

**Verificar:** vuelve a correr `netaudit`. `dns.port53_interception` y
`dns.no_dnssec` deben desaparecer, y la nota de bufferbloat subir a A o B.

### Nivel 2 — la arquitectura que quieres a largo plazo

**Segmenta la red.** Un SSID/VLAN por nivel de confianza:

| Red | Qué va ahí | Regla |
|---|---|---|
| Confianza | Tus computadores, tu teléfono | Acceso completo |
| Alexode | Backend del agente de voz, futuro ESP32 | Solo salida a internet + el puerto del backend desde Confianza |
| IoT | TV, ampolletas, cámaras, electrodomésticos | Solo salida a internet, **sin** acceso a las otras redes |
| Invitados | Visitas | Solo internet, con aislamiento entre clientes |

El punto de la segmentación es contener: cuando (no si) una ampolleta o una
cámara barata resulte comprometida, que no pueda ver ni tocar nada más.

**Acceso remoto por WireGuard o Tailscale, nunca abriendo puertos.** Si hay
CGNAT, el port forwarding directamente no funcionará; y si no lo hay, abrir un
puerto expone tu servicio a todo internet. Un túnel te da acceso desde fuera sin
exponer nada.

---

## 4. Alexode: tres arreglos concretos

El backend de este repositorio hoy tiene un problema real, independiente del
router: **`/interact` no pide credenciales** y `docker-compose.yml` publica el
puerto en `0.0.0.0`. Quien entre a tu WiFi puede gastar tu API key de Anthropic,
invocar tus herramientas MCP y leer lo que dijiste — las transcripciones viajan
en las cabeceras `X-Transcript` y `X-Response-Text`, sobre HTTP en claro.

Los tres arreglos, en orden de impacto:

1. **Secreto compartido.** Una cabecera `X-Alexode-Token` comparada con
   `secrets.compare_digest` contra una variable de entorno, exigida en
   `/interact` y `/interact/end`. Es una dependencia de FastAPI, unas 15 líneas.
2. **No publicar en todas las interfaces.** En `docker-compose.yml`, cambiar
   `"${PORT}:${PORT}"` por `"127.0.0.1:${PORT}:${PORT}"` si el cliente corre en
   el mismo equipo, o por la IP de la VLAN de confianza si no.
3. **TLS**, aunque sea con certificado propio: un proxy reverso (Caddy) delante
   del backend. Si no, el audio de tu casa y sus transcripciones viajan en claro
   por el aire.

Mientras tanto, el `SESSION_TTL_SECONDS` y el historial en memoria hacen que un
tercero en tu red pueda además inyectarse en una conversación en curso si
adivina el `session_id`.

**Verificar:** `netaudit` marca esto como `alexode.no_auth` (crítico) mientras
el backend responda `/health` con 200 desde otra IP de la LAN.

---

## 5. Lo que NO vale la pena hacer

Estas medidas son populares y no aportan seguridad real. Cuestan tiempo y dan
una falsa sensación de protección:

- **Ocultar el SSID.** La red sigue siendo visible para cualquier herramienta de
  escaneo, y además tus dispositivos van pregonando el nombre por ahí cuando la
  buscan. Empeora la privacidad en vez de mejorarla.
- **Filtrado por MAC.** Las MAC se clonan con un comando. Solo te molesta a ti
  cada vez que llega una visita.
- **Bajar la potencia de emisión** "para que no llegue a la calle". Degrada tu
  propia cobertura mucho antes que la del atacante, que tiene mejor antena.
- **Repetidores WiFi.** Reparten el ancho de banda a la mitad. Si necesitas
  cobertura, tira un cable o usa PLC hasta un segundo punto de acceso.
- **Cambiar el puerto del backend** para "esconderlo". Un escaneo lo encuentra en
  segundos. Sirve el token, no la oscuridad.

---

## 6. Orden recomendado

1. Corre `netaudit` **antes de tocar nada** y guarda ese JSON: es tu línea base.
2. Haz todo el Nivel 0.
3. Arregla el token de Alexode (`alexode.no_auth`).
4. Corre `netaudit` otra vez y compara con la línea base.
5. Decide sobre el router propio con los datos en la mano: si aparecieron
   `lan.tr069` y un bufferbloat de nota D o F, la decisión se justifica sola.
6. Nivel 1, y vuelve a medir.

La regla de fondo: **mide, cambia una cosa, vuelve a medir.** Es lo que separa
esto de una lista de consejos de internet.
