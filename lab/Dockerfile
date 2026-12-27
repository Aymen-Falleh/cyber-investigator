FROM python:3.12-slim
RUN pip install --no-cache-dir fastapi==0.168.5 uvicorn==0.58.0
WORKDIR /shop
COPY shop.py traffic.py ./
RUN mkdir files && echo "Lamp 30" > files/prices.txt && useradd shop
USER shop
CMD ["uvicorn", "shop:app", "--host", "0.0.0.0"]
