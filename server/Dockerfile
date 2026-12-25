FROM python:3.12-alpine
RUN apk add --no-cache tzdata
COPY app.py /app/
COPY static /app/static
CMD ["python","-u","/app/app.py"]
