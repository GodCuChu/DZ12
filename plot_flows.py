import os
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

sns.set()

csv_path = 'outputs/connections.csv'
if not os.path.exists(csv_path):
    print("Файл не найден:", csv_path)
    raise SystemExit(1)

# Читаем CSV
df = pd.read_csv(csv_path)

if df.empty:
    print("outputs/connections.csv пуст. Нет данных для построения.")
    raise SystemExit(0)

# Убедимся, что все нужные столбцы есть
needed = ['src','sport','dst','dport','proto','count']
for col in needed:
    if col not in df.columns:
        if col == 'count':
            df['count'] = 1
        else:
            df[col] = ''

# Заполняем NaN пустыми строками и приводим к str
for col in ['src','sport','dst','dport','proto']:
    df[col] = df[col].fillna('').astype(str)

# Приводим count к целому числу (если возможно), иначе к 1
df['count'] = pd.to_numeric(df['count'], errors='coerce').fillna(1).astype(int)

# Формируем читаемую строку потока
df['flow'] = df['src'] + ':' + df['sport'] + ' -> ' + df['dst'] + ':' + df['dport'] + ' (' + df['proto'] + ')'

# Берём топ-10 по count
top = df.sort_values(by='count', ascending=False).head(10)

if top.empty:
    print("Нет строк для построения графика (top пуст).")
    raise SystemExit(0)

os.makedirs('plots', exist_ok=True)
plt.figure(figsize=(12,6))
plt.barh(top['flow'], top['count'])
plt.gca().invert_yaxis()
plt.title('Top flows by packet count')
plt.xlabel('Count')
plt.tight_layout()
out = 'plots/top_flows.png'
plt.savefig(out)
print("Plot saved to", out)