import os
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

sns.set()

csv_path = 'outputs/dns_queries.csv'
if not os.path.exists(csv_path):
    print("Файл не найден:", csv_path)
    raise SystemExit(1)

# Попытка прочитать CSV и корректно преобразовать timestamp
df = pd.read_csv(csv_path)

if df.empty:
    print("Файл", csv_path, "пустой (нет DNS-запросов). График не будет создан.")
    raise SystemExit(0)

if 'timestamp' not in df.columns:
    print("В файле нет столбца 'timestamp'. Проверьте parse_pcap.py.")
    raise SystemExit(1)

# Преобразуем timestamp в datetime, некорректные значения станут NaT
df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')

# Удаляем строки без валидного timestamp
df = df.dropna(subset=['timestamp'])
if df.empty:
    print("Нет валидных datetime в столбце 'timestamp' после преобразования. График не будет создан.")
    raise SystemExit(0)

# Группировка по минутам
df['minute'] = df['timestamp'].dt.floor('T')
cnt = df.groupby('minute').size().reset_index(name='count')

os.makedirs('plots', exist_ok=True)
plt.figure(figsize=(12,5))
plt.plot(cnt['minute'], cnt['count'])
plt.title('DNS queries over time')
plt.xlabel('Time (minute)')
plt.ylabel('Number of DNS queries')
plt.tight_layout()
out = 'plots/dns_over_time.png'
plt.savefig(out)
print("Plot saved to", out)