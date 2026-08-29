# netaudit — auditoría de la red de casa

Mide tu red, la analiza contra umbrales explícitos y te entrega acciones
priorizadas. Pensado para responder una pregunta concreta: **¿qué está
haciendo mi ISP con mi tráfico, y qué puedo hacer al respecto?**

No hay nada que instalar: solo Python 3.9+ de la biblioteca estándar. Funciona
en Linux, macOS y Android (Termux).

## Uso

```bash
cd netaudit
python3 -m netaudit run                    # medir + analizar + informe (1-3 min)
python3 -m netaudit run --html informe.html --redact
python3 -m netaudit run --no-load          # sin descargas, para planes medidos
python3 -m netaudit collect                # solo medir, guarda el JSON crudo
python3 -m netaudit analyze medicion.json  # re-analizar sin volver a medir
```

Ejecútalo **desde un equipo conectado por WiFi** a la red que quieres auditar;
por cable no se puede escanear la radio. Córrelo un par de veces en momentos
distintos (una en hora punta, otra de madrugada): la comparación entre las dos
mediciones dice más que cualquiera de las dos por separado.

Código de salida: `1` si hay hallazgos críticos o altos, `0` si no. Sirve para
dejarlo en un cron y enterarte si algo cambia.

## Qué mide

| Colector | Pregunta que responde |
|---|---|
| `wifi` | ¿Con qué cifrado estás? ¿Qué canal es el menos saturado? ¿Llega bien la señal? |
| `dns` | ¿Tu ISP miente, espía o bloquea tus consultas DNS? ¿Puedes escaparte? |
| `wan` | ¿Tienes IP pública o CGNAT? ¿Está UPnP abierto? |
| `link` | Latencia, jitter, pérdida y **bufferbloat** (latencia bajo carga) |
| `lan` | Puertos del router, inventario de dispositivos, exposición de Alexode |

## Las pruebas que de verdad importan

**Intercepción del puerto 53.** Le preguntamos a `1.1.1.1`, `9.9.9.9` y
`8.8.8.8` algo que solo ellos saben responder: su propio identificador
(`id.server`, en clase CHAOS). Si las consultas normales funcionan pero la
huella falla en dos o más resolvers a la vez, hay un intermediario respondiendo
en su lugar — y cambiar el DNS en tu equipo no sirve de nada.

**Secuestro de NXDOMAIN.** Consultamos un dominio aleatorio que no existe. Debe
responder NXDOMAIN. Si devuelve una IP, alguien monetiza tus errores de tipeo.

**Validación DNSSEC.** Consultamos un dominio con firma deliberadamente
inválida (`sigfail.verteiltesysteme.net`) y otro con firma correcta. Un resolver
que valida rechaza el primero con SERVFAIL.

**Bufferbloat.** Medimos la latencia en reposo, saturamos el enlace con
descargas reales y volvemos a medir. La diferencia es el número que explica por
qué "se pone lento" aunque el test de velocidad dé bien.

## Privacidad

Todo se guarda en un JSON local; nada se sube a ninguna parte. La resolución de
fabricantes por MAC usa una lista corta incrustada en el código en vez de una
API online, precisamente para no filtrar el inventario de tu casa. Usa
`--redact` antes de compartir un informe: enmascara IPs públicas y MACs.

Las pruebas se limitan a **tu** red: tu gateway y las IPs que ya están en tu
tabla ARP. No hay barrido de rangos ajenos.

## Pruebas

```bash
python3 -m unittest discover -s tests -v   # 24 pruebas
```

Cubren el formato de los paquetes DNS, los umbrales de decisión y —lo más
importante— que una prueba que no se pudo ejecutar nunca se traduzca en un
aprobado.

## Documentos

- [`rules.md`](rules.md) — cada umbral y por qué está donde está.
- [`HARDENING.md`](HARDENING.md) — el plan: qué cambiar, en qué orden y por qué.
