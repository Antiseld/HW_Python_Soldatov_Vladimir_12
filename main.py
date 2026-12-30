import pandas as pd
import pyshark

records = []

cap = pyshark.FileCapture('dhcp.pcapng', display_filter='dns', keep_packets=False)
for pkt in cap:

        # --- Дата и время ---
        record = {
            'datetime': pkt.sniff_time.isoformat(),   # строка в ISO-формате, удобна для парсинга
            'epoch': pkt.frame_info.time_epoch,
            'packet_number': int(pkt.number),
            'length_bytes': int(pkt.length),
        }

        # --- Отправитель и получатель ---
        ip = pkt.ip
        transport = getattr(pkt, 'udp', None) or getattr(pkt, 'tcp', None)
        if transport is None:
            continue  # DNS не поверх UDP/TCP — пропускаем пакет

        record['ip_src'] = ip.src
        record['port_src'] = int(transport.srcport)
        record['ip_dst'] = ip.dst
        record['port_dst'] = int(transport.dstport)
        record['protocol'] = transport.layer_name.upper()
        record['ttl'] = int(ip.ttl)

        # MAC-адреса, если есть
        if hasattr(pkt, 'eth'):
            record['mac_src'] = pkt.eth.src
            record['mac_dst'] = pkt.eth.dst

        # --- DNS-содержимое ---
        dns = pkt.dns
        is_resp = dns.flags_response == '1'
        record['dns_type'] = 'response' if is_resp else 'query'
        record['transaction_id'] = dns.id
        record['response_code'] = dns.flags_rcode if is_resp else None

        QTYPES = {'1': 'A', '2': 'NS', '5': 'CNAME', '6': 'SOA',
                  '12': 'PTR', '15': 'MX', '28': 'AAAA'}


        def as_list(v):
            return v if isinstance(v, list) else ([] if v is None else [v])


        # Собираем значения всех полей в словарь: имя поля -> список значений
        flat = {}
        for name in dns.field_names:
            if not name:
                continue  # пустое имя — артефакт разбора
            try:
                container = getattr(dns, name)
            except AttributeError:
                continue
            if hasattr(container, 'get_default_value'):
                values = [container.get_default_value()]
            else:
                values = []
                for f in container:
                    v = f.get_default_value()
                    values.append(v if v is not None else str(f))
            if values:
                flat[name] = values[0] if len(values) == 1 else values

        # Запросы: qry_name и qry_type идут параллельными списками
        qnames = as_list(flat.get('qry_name'))
        qtypes = as_list(flat.get('qry_type'))
        record['queries'] = [{'name': n, 'type': QTYPES.get(t, t)}
                             for n, t in zip(qnames, qtypes)]

        # Ответы: resp_name / resp_type / resp_ttl — тоже параллельные
        rnames = as_list(flat.get('resp_name'))
        rtypes = as_list(flat.get('resp_type'))
        rttls = as_list(flat.get('resp_ttl'))
        record['answers'] = [
            {'name': n,
             'type': QTYPES.get(t, t),
             'ttl': rttls[i] if i < len(rttls) else None}
            for i, (n, t) in enumerate(zip(rnames, rtypes))
        ]

        # Сами значения записей — отдельным блоком, чтобы ничего не потерять
        value_keys = [k for k in flat
                      if k in ('a', 'aaaa', 'cname', 'ns', 'mx', 'ptr_domain_name')
                      or k.startswith('soa_')]
        record['answer_values'] = {k: flat[k] for k in value_keys}
        records.append(record)

df_dns = pd.DataFrame(records)
cap.close()

exploded = df_dns.explode('answers')
domain_counts = exploded['answers'].apply(
    lambda a: a.get('name') if isinstance(a, dict) else None).value_counts()



import matplotlib.pyplot as plt

df_dns['time'] = pd.to_datetime(df_dns['datetime'])
df_dns['minute'] = df_dns['time'].dt.floor('min')

dns_by_time = df_dns.groupby('minute').size()

plt.figure()
dns_by_time.plot()
plt.xlabel('Время')
plt.ylabel('Количество DNS-запросов')
plt.title('DNS-запросы по времени')
plt.show()


names = df_dns['answers'].apply(
    lambda answers: [a.get('name') for a in (answers or []) if isinstance(a, dict)]
)

freq = names.explode().dropna().value_counts().sort_values(ascending=False)
print(freq)

out = freq.rename_axis('name').reset_index(name='count')
out['length'] = out['name'].str.len()
out.to_csv('dns_names.csv', index=False, encoding='utf-8-sig')


fig, ax = plt.subplots(figsize=(10, 5))
freq.plot(kind='bar', ax=ax, color='steelblue')

ax.set_title('Частота имён в DNS answers')
ax.set_xlabel('Имя (name)')
ax.set_ylabel('Количество появлений')
ax.tick_params(axis='x', rotation=45)


for i, (name, count) in enumerate(freq.items()):
    ax.text(i, count + 0.02, str(count), ha='center', va='bottom')

plt.tight_layout()
plt.savefig('dns_answers_freq.png', dpi=150)
plt.show()

