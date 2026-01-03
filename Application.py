import streamlit as st
import pandas as pd
import pickle
import numpy as np


#   STYLE CSS COMPLET 
st.markdown(
    """
    <style>
    /* Header principal */
    .header {
        background: linear-gradient(90deg, #1e3a8a 0%, #172554 100%);
        padding: 2rem 4rem;
        border-radius: 0 0 20px 20px;
        color: white;
        font-weight: 800;
        font-size: 2.5rem;
        text-align: center;
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        margin-bottom: 2rem;
        max-width: 1000px;
        margin-left: auto;
        margin-right: auto;
        box-shadow: 0 10px 20px rgba(0, 0, 0, 0.2);
    }

    .subheader {
        font-size: 1rem;
        color: #f0f4f8;
        text-align: center;
        margin-top: -1.5rem;
        margin-bottom: 2.5rem;
    }

    button[data-baseweb="button"] {
        background-color: #4a90e2 !important;
        color: white !important;
        border-radius: 25px !important;
        padding: 0.6rem 1.8rem !important;
        font-weight: 700 !important;
        font-size: 1rem !important;
        border: none !important;
    }
    button[data-baseweb="button"]:hover {
        background-color: #357ab8 !important;
    }

    /* Box de prédiction de base */
    .prediction-box {
        border-radius: 15px;
        padding: 1.5rem 2rem;
        margin: 1rem auto 1.3rem auto;
        max-width: 600px;
        color: white;
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        font-weight: 700;
        font-size: 1.8rem;
        text-align: center;
        user-select: none;
    }

    /* Trafic légitime → bleu foncé */
    .prediction-benign {
        background: #1e40af;
        box-shadow: 0 0 15px rgba(30, 64, 175, 0.6);
    }

    /* Attaque détectée → rouge foncé */
    .prediction-attack {
        background: #991b1b;            /* Rouge foncé élégant */
        box-shadow: 0 0 25px rgba(153, 27, 27, 0.8);  /* Lueur rouge intense */
    }

    /* Footer */
    .footer {
        background-color: #0f172a;
        color: #94a3b8;
        text-align: center;
        padding: 1.2rem;
        font-size: 0.95rem;
        position: fixed;
        bottom: 0;
        left: 0;
        right: 0;
        z-index: 1000;
        box-shadow: 0 -4px 12px rgba(0,0,0,0.4);
        border-top: 1px solid #1e293b;
    }

    /* Barre latérale GAUCHE */
    .sidebar-left {
        position: fixed;
        top: 80px;
        left: 0;
        bottom: 70px;
        width: 260px;
        background: linear-gradient(to bottom, #334155, #1e293b);
        color: white;
        padding: 2rem 1.8rem;
        font-family: 'Segoe UI', sans-serif;
        font-size: 0.95rem;
        box-shadow: 6px 0 15px rgba(0,0,0,0.35);
        z-index: 900;
        overflow-y: auto;
    }

    .sidebar-left h3 {
        color: #60a5fa;
        margin-bottom: 1.4rem;
        font-size: 1.3rem;
        border-bottom: 1px solid #475569;
        padding-bottom: 0.8rem;
    }

    .sidebar-left ul {
        list-style: none;
        padding: 0;
        margin: 1.2rem 0;
    }

    .sidebar-left li {
        margin: 0.8rem 0;
        color: #cbd5e1;
    }

    .sidebar-left strong {
        color: #93c5fd;
    }

    .main-content {
        margin-left: 280px;
    }
    </style>
    """,
    unsafe_allow_html=True
)

#   HEADER
st.markdown('<div class="header">🛡️ Attack Type Detection</div>', unsafe_allow_html=True)
st.markdown('<div class="subheader">Votre bouclier contre les menaces en ligne</div>', unsafe_allow_html=True)

st.markdown('<div class="main-content">', unsafe_allow_html=True)

st.write("Entrez le fichier Excel à analyser :")
uploaded_file = st.file_uploader("Upload your Excel file", type=["xlsx"], key="file_uploader")

#   CLASSES

attack_type_dict = {
    'ARP_poisioning': np.int64(0),
    'DDOS_Slowloris': np.int64(1),
    'DOS_SYN_Hping': np.int64(2),
    'MQTT_Publish': np.int64(3),
    'Metasploit_Brute_Force_SSH': np.int64(4),
    'NMAP_FIN_SCAN': np.int64(5),
    'NMAP_OS_DETECTION': np.int64(6),
    'NMAP_TCP_scan': np.int64(7),
    'NMAP_UDP_SCAN': np.int64(8),
    'NMAP_XMAS_TREE_SCAN': np.int64(9),
    'Thing_Speak': np.int64(10),
    'Wipro_bulb': np.int64(11)
}

benign_classes = {'MQTT_Publish', 'Thing_Speak', 'Wipro_bulb'}

st.markdown("### 🔍 Signification des classes **Attack_type**")
for attack, code in attack_type_dict.items():
    st.markdown(f"- **{attack}** : code = `{code}`")

#   MODÈLE

@st.cache_resource
def load_pipeline():
    try:
        with open("pipeline.pkl", "rb") as f:
            pipeline = pickle.load(f)
        with open("final_model.pkl", "rb") as f:
            label_encoder = pickle.load(f)
        return pipeline, label_encoder
    except Exception as e:
        st.error(f"Erreur lors du chargement des fichiers pickle : {e}")
        raise e

pipeline, label_encoder = load_pipeline()


#   PRÉDICTION

if uploaded_file is not None:
    df = pd.read_excel(uploaded_file)

    st.subheader("📄 Aperçu des données")
    st.write(df.head())

    predictions = pipeline.predict(df)
    decoded_predictions = label_encoder.inverse_transform(predictions)

    st.subheader(" Classe Prédite")
    for pred in decoded_predictions:
        if pred in benign_classes:
            st.markdown(f'<div class="prediction-box prediction-benign">{pred}<br><small>✓ Trafic légitime</small></div>', unsafe_allow_html=True)
        else:
            st.markdown(f'<div class="prediction-box prediction-attack">{pred}<br><small> ATTAQUE DÉTECTÉE !</small></div>', unsafe_allow_html=True)

    if hasattr(pipeline.named_steps["classifier"], "predict_proba"):
        probs = pipeline.predict_proba(df)
        proba_df = pd.DataFrame(probs, columns=label_encoder.classes_)
        st.subheader("📊 Probabilités de Prédiction")
        st.write(proba_df)

else:
    st.info("➡️ Veuillez uploader un fichier Excel (.xlsx) pour commencer la prédiction.")

st.markdown('</div>', unsafe_allow_html=True)

#   BARRE LATÉRALE GAUCHE

st.markdown(
    """
    <div class="sidebar-left">
        <h3>🛡️ Types d'attaques détectées</h3>
        <ul>
            <li><strong>Attaques réseau de bas niveau :</strong><br>ARP_poisoning</li>
            <li><strong>Attaques par déni de service :</strong><br>DDOS_Slowloris,<br>DOS_SYN_Hping</li>
            <li><strong>Techniques de reconnaissance Nmap :</strong><br>NMAP_FIN_SCAN,<br>NMAP_OS_DETECTION,<br>NMAP_TCP_scan,<br>NMAP_UDP_SCAN,<br>NMAP_XMAS_TREE_SCAN</li>
            <li><strong>Force brute :</strong><br>Metasploit_Brute_Force_SSH</li>
            <li><strong>Trafic IoT légitime :</strong><br>MQTT_Publish,<br>Thing_Speak,<br>Wipro_bulb</li>
        </ul>
        <p style="margin-top: 2rem; font-size: 0.9rem; color: #94a3b8;">
            Précision moyenne du modèle : 94-97%
        </p>
    </div>
    """,
    unsafe_allow_html=True
)

#   FOOTER

st.markdown(
    """
    <div class="footer">
        © 2026 - Attack Type Detection | Powered by Machine Learning • Made by khawla Kadiri
    </div>
    """,
    unsafe_allow_html=True
)