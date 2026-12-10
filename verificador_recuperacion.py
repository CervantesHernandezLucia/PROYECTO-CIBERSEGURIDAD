#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Verificador de preguntas de recuperación (Proyecto Final de Ciberseguridad, ESCOM-IPN)

Evalúa una pregunta de recuperación (y, opcionalmente, su respuesta) y propone
alternativas menos predecibles. Enfoque DEFENSIVO y ÉTICO:
  - Todo se ejecuta en local, sin conexión a internet.
  - La respuesta se pide con getpass (no se ve en pantalla), nunca se imprime,
    nunca se guarda en disco ni se envía a ningún servicio.
  - Solo sirve para revisar las preguntas de TUS propias cuentas.

Uso:
  python3 verificador_recuperacion.py                 # modo interactivo
  python3 verificador_recuperacion.py --demo          # demostración con datos ficticios
  python3 verificador_recuperacion.py -p "¿Cómo se llamaba tu primera mascota?" --perfil "Firulais,Puebla,1999"
  python3 verificador_recuperacion.py --generar 5     # solo genera 5 respuestas alternativas
"""
import argparse
import difflib
import getpass
import math
import re
import secrets
import string
import sys
import unicodedata

# ---------------------------------------------------------------------------
# 1. Base de conocimiento local
# ---------------------------------------------------------------------------
# publica: qué tan fácil es encontrar la respuesta en redes sociales/registros (0-10)
# adivinable: qué tan pocas opciones razonables existen (0-10)
PREGUNTAS_CONOCIDAS = [
    ("apellido de soltera de tu madre", "familia", 8, 7),
    ("nombre de tu primera mascota", "mascota", 8, 8),
    ("ciudad donde naciste", "lugar", 9, 8),
    ("nombre de tu escuela primaria", "escuela", 8, 6),
    ("cual es tu color favorito", "color", 5, 10),
    ("marca de tu primer auto", "auto", 6, 9),
    ("nombre de tu mejor amigo de la infancia", "persona", 8, 6),
    ("cual es tu comida favorita", "comida", 6, 9),
    ("en que ciudad se conocieron tus padres", "lugar", 7, 8),
    ("cual es tu pelicula favorita", "gusto", 6, 8),
    ("segundo nombre de tu padre o madre", "familia", 7, 6),
    ("fecha de nacimiento de tu pareja", "fecha", 8, 7),
    ("nombre de tu primer jefe o profesor", "persona", 6, 5),
    ("calle donde creciste", "lugar", 8, 6),
    ("cual es tu equipo deportivo favorito", "gusto", 7, 9),
    ("cual fue tu primer numero de telefono", "numero", 5, 5),
]

PALABRAS_CLAVE_PERSONALES = {
    "mascota": "mascota", "perro": "mascota", "gato": "mascota",
    "naciste": "lugar", "nacimiento": "fecha", "ciudad": "lugar", "calle": "lugar",
    "escuela": "escuela", "primaria": "escuela", "secundaria": "escuela",
    "madre": "familia", "padre": "familia", "hermano": "familia", "abuelo": "familia",
    "favorito": "gusto", "favorita": "gusto", "color": "color", "auto": "auto",
    "amigo": "persona", "pareja": "persona", "novio": "persona", "novia": "persona",
}

# Respuestas muy comunes por categoría (muestra didáctica; en un caso real se
# ampliaría con listas locales descargadas previamente).
RESPUESTAS_COMUNES = {
    "color": {"azul", "rojo", "negro", "verde", "morado", "rosa", "blanco", "amarillo", "naranja"},
    "mascota": {"max", "luna", "firulais", "rocky", "toby", "bella", "lola", "coco", "pelusa", "bobby",
                "nina", "princesa", "chispa", "canela", "negro", "tommy"},
    "auto": {"nissan", "chevrolet", "volkswagen", "ford", "toyota", "honda", "tsuru", "jetta", "vocho",
             "chevy", "mazda", "kia"},
    "lugar": {"mexico", "cdmx", "ciudad de mexico", "guadalajara", "monterrey", "puebla", "queretaro",
              "toluca", "tijuana", "leon", "merida", "cancun"},
    "familia": {"garcia", "hernandez", "lopez", "martinez", "gonzalez", "perez", "rodriguez", "sanchez",
                "ramirez", "flores", "gomez", "diaz"},
    "comida": {"pizza", "tacos", "pasta", "hamburguesa", "sushi", "enchiladas", "pozole"},
    "gusto": {"america", "chivas", "pumas", "cruz azul", "titanic", "avatar", "toy story"},
    "persona": {"juan", "jose", "maria", "carlos", "luis", "pedro", "ana", "luis", "miguel"},
    "escuela": {"benito juarez", "miguel hidalgo", "justo sierra", "lazaro cardenas", "revolucion"},
}
RESPUESTAS_GENERICAS = {"123456", "password", "contrasena", "1234", "qwerty", "admin", "si", "no",
                        "nose", "no se", "ninguna", "test", "prueba", "abc123", "asdf"}

# Lista de palabras para generar respuestas alternativas (~236 palabras, cerca de 7.9 bits por palabra).
PALABRAS = """
abeja acero aguila alamo alba alce almeja amapola ancla andamio anillo arbol arena arroyo astro atlas
aurora avena azotea bahia balcon bambu barco barro bazar bosque brisa bruma buho caballo cactus cafe
caliza camino campana canoa cantera caoba cascada cedro cerro charco cielo cima cobre colina coral
cordel cosecha cuarzo cueva delfin desierto dique duna ebano eclipse ecuador encino escarcha espiga
estanque estrella faro fogata fresno fuente galera garza geiser glaciar granizo grulla guijarro halcon
hamaca hangar helecho hielo hongo horizonte huerto iglesia isla jacaranda jaguar jardin junco kiosco
lago laguna laurel lava lechuza liana lince llanura lluvia lobo luciernaga lupa madera magnolia mapa
marea marmol meseta mirlo molino monte musgo nacar nevada niebla nogal nube oasis ocaso olivo onda
orilla oruga otono ovillo palmera pampa panal paramo pavo pino pizarra planeta playa pluma
polen portal pradera puente quetzal rafaga rama rancho raiz rio roble rocio roca rosal ruta sabana
salina sauce selva sendero sierra silbato sol surco tambor tapiz tejado tigre tinta tomillo torre
trigo tulipan tundra turquesa umbral valle vapor velero vereda vertice viento vid volcan yunque
zafiro zanja zarza zorro zenit abedul acantilado agave albatros alerce almendro arce arrecife bastion
bello brujula bufanda cardo carrizo cometa corriente crater dalia dehesa dorado ensenada escudo
farol fiordo flecha fragua gaviota gruta heno ibis jade lirio lumbre manglar maiz mimbre nenufar ocelote
pedernal pergamino quimera remo rubi saliente taiga uva vendaval yedra zafra ambar
""".split()
PALABRAS = sorted(set(PALABRAS))


# ---------------------------------------------------------------------------
# 2. Utilidades
# ---------------------------------------------------------------------------
def normalizar(texto: str) -> str:
    """Minúsculas, sin acentos ni signos, espacios simples."""
    texto = unicodedata.normalize("NFD", texto.lower())
    texto = "".join(c for c in texto if unicodedata.category(c) != "Mn")
    texto = re.sub(r"[^a-z0-9ñ ]+", " ", texto)
    return re.sub(r"\s+", " ", texto).strip()


def clasificar_pregunta(pregunta: str):
    """Devuelve (categoria, publica, adivinable, coincidencia, conocida)."""
    p = normalizar(pregunta)
    mejor, ratio = None, 0.0
    for texto, cat, pub, adiv in PREGUNTAS_CONOCIDAS:
        r = difflib.SequenceMatcher(None, p, texto).ratio()
        # También cuenta si el texto conocido está contenido en la pregunta
        if texto in p:
            r = max(r, 0.9)
        if r > ratio:
            ratio, mejor = r, (texto, cat, pub, adiv)
    if mejor and ratio >= 0.55:
        return mejor[1], mejor[2], mejor[3], round(ratio, 2), True
    for clave, cat in PALABRAS_CLAVE_PERSONALES.items():
        if clave in p.split():
            return cat, 6, 6, 0.0, False
    return "personalizada", 3, 3, 0.0, False


def entropia_estimada(respuesta: str) -> float:
    """Estimación simple (bits) por tamaño del alfabeto usado y longitud."""
    r = respuesta
    pool = 0
    pool += 26 if re.search(r"[a-z]", r) else 0
    pool += 26 if re.search(r"[A-Z]", r) else 0
    pool += 10 if re.search(r"\d", r) else 0
    pool += 33 if re.search(r"[^A-Za-z0-9]", r) else 0
    if pool == 0:
        return 0.0
    bits = len(r) * math.log2(pool)
    # Penaliza repeticiones y secuencias obvias
    if re.search(r"(.)\1{2,}", r):
        bits *= 0.6
    if re.search(r"(0123|1234|2345|abcd|qwer|asdf)", r.lower()):
        bits *= 0.5
    return bits


# ---------------------------------------------------------------------------
# 3. Evaluación
# ---------------------------------------------------------------------------
def evaluar_pregunta(pregunta: str) -> dict:
    cat, pub, adiv, ratio, conocida = clasificar_pregunta(pregunta)
    riesgo = round((pub * 0.6 + adiv * 0.4) * 10)
    hallazgos = []
    if conocida:
        hallazgos.append(f"Pregunta tipo '{cat}' muy usada en el catálogo de preguntas de recuperación "
                         f"(similitud {ratio:.0%}).")
    if pub >= 7:
        hallazgos.append("La respuesta suele ser localizable en redes sociales, actas o por familiares (OSINT).")
    if adiv >= 8:
        hallazgos.append("Existen muy pocas respuestas posibles: un atacante puede probarlas todas rápido.")
    if cat == "personalizada":
        hallazgos.append("Pregunta poco común: bien si la respuesta no es un dato público tuyo.")
    return {"categoria": cat, "riesgo": riesgo, "hallazgos": hallazgos}


def evaluar_respuesta(respuesta: str, categoria: str, perfil: list) -> dict:
    """Evalúa la respuesta SIN imprimirla jamás."""
    n = normalizar(respuesta)
    hallazgos, riesgo = [], 0
    if len(respuesta) < 8:
        riesgo += 30
        hallazgos.append(f"Respuesta muy corta ({len(respuesta)} caracteres).")
    if n in RESPUESTAS_GENERICAS:
        riesgo += 60
        hallazgos.append("Es una respuesta genérica/de lista de contraseñas débiles.")
    if n in RESPUESTAS_COMUNES.get(categoria, set()):
        riesgo += 50
        hallazgos.append("Está entre las respuestas más comunes para ese tipo de pregunta.")
    for dato in perfil:
        d = normalizar(dato)
        if len(d) >= 3 and d in n:
            riesgo += 40
            hallazgos.append("Contiene un dato personal que indicaste en el perfil (fácil de averiguar).")
            break
    bits = entropia_estimada(respuesta)
    if bits < 28:
        riesgo += 30
        hallazgos.append(f"Entropía estimada muy baja (~{bits:.0f} bits).")
    elif bits < 50:
        riesgo += 15
        hallazgos.append(f"Entropía estimada media (~{bits:.0f} bits).")
    return {"riesgo": min(riesgo, 100), "bits": bits, "hallazgos": hallazgos}


def nivel(riesgo: int) -> str:
    if riesgo >= 75:
        return "CRÍTICO"
    if riesgo >= 55:
        return "ALTO"
    if riesgo >= 35:
        return "MEDIO"
    return "BAJO"


# ---------------------------------------------------------------------------
# 4. Alternativas menos predecibles
# ---------------------------------------------------------------------------
def generar_respuesta_aleatoria(n_palabras: int = 5) -> tuple:
    """Frase aleatoria con secrets (CSPRNG). Devuelve (frase, bits de entropía)."""
    palabras = secrets.SystemRandom().sample(PALABRAS, n_palabras)  # sin repetir
    numero = secrets.randbelow(100)
    simbolo = secrets.choice("!#$%&*+-=?@")
    frase = "-".join(palabras) + f"{simbolo}{numero:02d}"
    bits = (math.log2(math.perm(len(PALABRAS), n_palabras)) + math.log2(100) + math.log2(10))
    return frase, bits


def alternativas(categoria: str) -> list:
    return [
        "Trata la respuesta como una SEGUNDA CONTRASEÑA: no tiene que ser verdad ni tener relación "
        "con la pregunta. Guárdala en un gestor de contraseñas.",
        "Si el servicio permite preguntas personalizadas, escribe una cuyo dato no exista en internet "
        "(un recuerdo que nunca hayas publicado ni contado).",
        "Mejor aún: desactiva las preguntas de recuperación y usa MFA (app autenticadora) + códigos "
        "de respaldo guardados sin conexión.",
        "No uses la misma respuesta en dos servicios.",
    ]


def mostrar_alternativas(n: int = 3):
    print("\nAlternativas de respuesta generadas con secrets (no relacionadas con tu vida):")
    for i in range(1, n + 1):
        frase, bits = generar_respuesta_aleatoria()
        print(f"  {i}. {frase}    (~{bits:.0f} bits de entropía)")


# ---------------------------------------------------------------------------
# 5. Salida
# ---------------------------------------------------------------------------
def barra(riesgo: int) -> str:
    llenos = riesgo // 5
    return "[" + "#" * llenos + "." * (20 - llenos) + f"] {riesgo}/100"


def reporte(pregunta: str, respuesta: str = None, perfil: list = None):
    perfil = perfil or []
    rp = evaluar_pregunta(pregunta)
    print("\n" + "=" * 64)
    print(f"Pregunta : {pregunta}")
    print(f"Categoría: {rp['categoria']}")
    print(f"Riesgo de la PREGUNTA : {barra(rp['riesgo'])}  -> {nivel(rp['riesgo'])}")
    for h in rp["hallazgos"]:
        print(f"  - {h}")
    total = rp["riesgo"]
    if respuesta is not None:
        ra = evaluar_respuesta(respuesta, rp["categoria"], perfil)
        print(f"Riesgo de la RESPUESTA: {barra(ra['riesgo'])}  -> {nivel(ra['riesgo'])}")
        for h in ra["hallazgos"]:
            print(f"  - {h}")
        total = round(rp["riesgo"] * 0.5 + ra["riesgo"] * 0.5)
        if ra["riesgo"] >= 75:
            total = max(total, 75)
    print(f"RIESGO GLOBAL         : {barra(total)}  -> {nivel(total)}")
    if total >= 35:
        print("\nRecomendaciones:")
        for r in alternativas(rp["categoria"]):
            print(f"  * {r}")
        mostrar_alternativas()
    else:
        print("\nBuen resultado. Aun así, guarda la respuesta en un gestor y activa MFA.")
    print("=" * 64)
    return total


def demo():
    print("DEMOSTRACIÓN con datos FICTICIOS (no son datos reales de nadie)\n")
    perfil = ["Firulais", "Puebla", "1999"]
    casos = [
        ("¿Cuál es el nombre de tu primera mascota?", "Firulais"),
        ("¿Cuál es tu color favorito?", "azul"),
        ("¿En qué ciudad naciste?", "Puebla 1999"),
        ("Pregunta propia: ¿qué sonaba en la radio del taller?", "tr0mpo-Viol3ta-9"),
    ]
    for preg, resp in casos:
        reporte(preg, resp, perfil)


def modo_interactivo():
    print("== Verificador de preguntas de recuperación ==")
    print("Todo ocurre en tu equipo. La respuesta no se muestra ni se guarda.\n")
    preg = input("Escribe la pregunta de recuperación a revisar: ").strip()
    if not preg:
        print("No se escribió ninguna pregunta.")
        return
    perfil_txt = input("Datos tuyos que podrían ser públicos (nombre de mascota, ciudad, año...), "
                       "separados por coma [opcional]: ")
    perfil = [x.strip() for x in perfil_txt.split(",") if x.strip()]
    resp = getpass.getpass("Respuesta actual (oculta, Enter para omitir): ")
    reporte(preg, resp if resp else None, perfil)


def main():
    ap = argparse.ArgumentParser(description="Verificador de preguntas de recuperación (uso defensivo)")
    ap.add_argument("-p", "--pregunta", help="pregunta de recuperación a evaluar")
    ap.add_argument("-r", "--respuesta", help="respuesta (¡se verá en el historial de la terminal! "
                                              "mejor omitir y usar el modo interactivo)")
    ap.add_argument("--perfil", help="datos propios separados por coma (mascota, ciudad, año)")
    ap.add_argument("--demo", action="store_true", help="ejecuta casos ficticios")
    ap.add_argument("--generar", type=int, metavar="N", help="solo genera N respuestas alternativas")
    a = ap.parse_args()

    if a.demo:
        demo()
    elif a.generar:
        mostrar_alternativas(a.generar)
    elif a.pregunta:
        perfil = [x.strip() for x in (a.perfil or "").split(",") if x.strip()]
        reporte(a.pregunta, a.respuesta, perfil)
    else:
        modo_interactivo()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nCancelado.")
        sys.exit(1)
