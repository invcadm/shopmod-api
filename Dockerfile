FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY ape.py sites.txt emails_pool.enc ./
RUN python -c "import pathlib; p=pathlib.Path('ape.py').read_text(); assert 'prefetchShippingRatesStrategy' not in p, 'removed Shopify field found'"

EXPOSE 8081

CMD ["python", "ape.py"]
