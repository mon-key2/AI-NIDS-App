# Network Intrusion Detection with Machine Learning (UNSW-NB15)

## Streamlit website:

 https://ai-nids-app.streamlit.app/

 ## Members:
 
 Ahmed Haitham 232004198
 
 Amro Adel 241004421
 
 Shihab mohamed 241005526

## Dataset
 
**UNSW-NB15**, created by the Cyber Range Lab of the Australian Centre for Cyber Security (ACCS), UNSW Canberra. It was built by generating realistic normal traffic and synthetic modern attacks with the IXIA PerfectStorm tool, capturing the packets, and extracting flow features with the Argus and Bro-IDS tools.
 
- **Paper:** N. Moustafa and J. Slay, "UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)", Military Communications and Information Systems Conference (MilCIS), 2015.
- **Dataset page:** https://research.unsw.edu.au/projects/unsw-nb15-dataset
- **Files used:** the official partition, `UNSW_NB15_training-set.csv` (175,341 rows) and `UNSW_NB15_testing-set.csv` (82,332 rows).
- **Columns:** 42 features (3 categorical: `proto`, `service`, `state`; the rest numeric), plus `id`, `attack_cat` (attack family) and `label` (target).
- **Attack families:** Generic, Exploits, Fuzzers, DoS, Reconnaissance, Analysis, Backdoor, Shellcode, Worms.
 
The dataset is public and free for academic use. Please cite the paper above if you reuse it.
