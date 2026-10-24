import requests


def ping(url):
    return requests.get(url).status_code
