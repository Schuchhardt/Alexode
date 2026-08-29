# Umbrales y por qué

Cada regla de `netaudit/rules.py` toma una decisión a partir de un número. Aquí
está el razonamiento detrás de cada número, para que puedas discutirlo en vez de
tener que confiar en él.

## Principio general: la ausencia de datos no es un aprobado

La forma más fácil de escribir un auditor inútil es que devuelva "todo bien"
cuando en realidad no pudo medir. Por eso:

- Una prueba que falla produce un hallazgo de severidad `unknown`, nunca silencio.
- El test de bufferbloat se **descarta** si la descarga no generó al menos 2 MB
  de carga: sin carga real, una latencia estable no significa nada.
- El veredicto de CGNAT tiene tres estados (`yes` / `no` / `unknown`), no dos.

Hay pruebas para esto en `tests/test_netaudit.py::TestNoFalsePasses`.

## DNS

| Regla | Umbral | Justificación |
|---|---|---|
| Secuestro de NXDOMAIN | cualquier IP devuelta para un dominio inexistente | No admite grises: o responde NXDOMAIN o está mintiendo. |
| Intercepción del 53 | **≥ 2** resolvers fallan la huella mientras responden consultas normales | Con uno solo podría ser política de ese resolver (Quad9 filtra, algunos anycast no exponen `id.server`). Exigir dos hace falsos positivos muy improbables. |
| DNSSEC | debe rechazar `sigfail` **y** resolver `sigok` | Pedir solo lo primero confundiría "valida" con "está caído". |
| Bloqueo de dominios | ISP responde NXDOMAIN o `0.0.0.0`/`127.0.0.1` mientras 3 resolvers públicos sí resuelven | Un CDN devuelve IPs distintas a cada quien: eso es normal y **no** se marca. Solo cuenta el agujero negro inequívoco. |

Severidad: el secuestro y la intercepción son `alto` porque afectan a todo el
tráfico de la casa. La falta de DNSSEC es `medio`: es una debilidad real, pero
requiere que alguien la explote activamente.

## Enlace

**Bufferbloat** (latencia añadida bajo carga), misma escala que usa Waveform:

| Añadido | Nota | Qué se nota |
|---|---|---|
| < 30 ms | A | Nada. |
| 30–60 ms | B | Nada en la práctica. |
| 60–100 ms | C | Videollamadas algo torpes si alguien descarga. |
| 100–200 ms | D | La llamada se corta cuando otro usa la red. |
| > 200 ms | F | Inutilizable bajo carga. |

Solo se reporta desde C. La acción recomendada —SQM con CAKE al **90%** de la
velocidad medida— usa ese porcentaje porque el control de colas necesita ser el
cuello de botella: si limitas al 100% la cola vuelve a formarse aguas arriba,
en el equipo del ISP, donde tú no mandas.

**Jitter > 30 ms** → `medio`; **> 60 ms** → `alto`. Bajo 30 ms la voz no se
percibe entrecortada. Es más determinante que la velocidad para el agente de voz
de este repo.

**Pérdida > 1%** → `medio`; **> 5%** → `alto`. Sobre 1% TCP ya retransmite lo
suficiente como para notarse; sobre 5% lo interactivo se cae.

## WiFi

**Puntaje de canal (2.4 GHz).** Para cada canal candidato (solo 1, 6 y 11, los
únicos que no se solapan entre sí):

```
puntaje(c) = Σ  solape(canal_vecino - c) × fuerza(rssi_vecino)
```

- `solape(d) = max(0, (5 - |d|) / 5)` — cada canal ocupa ~20 MHz y están
  espaciados 5 MHz, así que a 5 de distancia ya no se pisan.
- `fuerza(rssi) = (rssi + 90) / 60`, acotado a [0, 1] — un vecino a -45 dBm
  estorba muchísimo más que uno a -85 dBm.

**Solo se recomienda cambiar si la mejora supera el 30%.** Cambiar de canal por
un 5% es ruido de medición, y cada cambio corta a todos los dispositivos.

**Cifrado.** WEP, TKIP o red abierta → `crítico`, sin matices: son roturas
prácticas y publicadas. WPA2 sin WPA3 → `bajo`, no alto: el ataque exige capturar
el handshake y luego romper la passphrase offline, así que el riesgo real depende
de la longitud de tu clave, no del protocolo.

**Señal < -70 dBm** → `medio`. Bajo ese nivel el equipo negocia tasas bajas, y
una tasa baja ocupa el aire más tiempo, degradando a toda la casa, no solo a ese
dispositivo.

## Router y LAN

| Hallazgo | Severidad | Por qué |
|---|---|---|
| Telnet (23) abierto | crítico | Credenciales en claro; es el vector de las botnets tipo Mirai. |
| TR-069 (7547) abierto | alto | El ISP puede reconfigurar el equipo, ver tus dispositivos y actualizar firmware sin avisar. Normalmente no se puede apagar: la respuesta es un router propio detrás. |
| UPnP activo | alto | No autentica: cualquier aparato de la casa puede abrirse un puerto hacia internet sin permiso. |
| Panel solo en HTTP | medio | Tu contraseña de admin viaja en claro por el WiFi. |
| Backend de Alexode sin auth | crítico | Ver `HARDENING.md`. |

CGNAT se reporta como `info`, no como problema: reduce tu exposición entrante
(nadie te escanea desde internet) a cambio de control. Lo importante es saberlo,
porque decide cómo accedes a casa desde fuera.

## Puntaje global

Se descuenta de 100: crítico −25, alto −15, medio −8, bajo −3, sin dato −4.
Es una heurística para ordenar, no una métrica con significado absoluto: **lee
los hallazgos, no el número**.
