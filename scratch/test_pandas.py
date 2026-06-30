import pandas as pd

dates = ['2026-06-14 20:30:00', '2026-06-14 20:30:00', '2026-06-14 20:30:01']
df = pd.DataFrame({'timestamp': pd.to_datetime(dates), 'val': [1, 2, 3]})
df = df.sort_values('timestamp')
df = df.set_index('timestamp')
print("Is monotonic:", df.index.is_monotonic_increasing)
try:
    print(df.rolling('10s')['val'].count())
except Exception as e:
    print("Error:", e)
