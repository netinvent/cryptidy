"""
Messages encrypted with cryptidy 1.2.4 on Python 3.13, which newer versions must keep reading

The classes of these messages belong to a legacy_app module that does not exist here
"""

AES_KEY = b"0123456789abcdef0123456789abcdef"

# Only used by tests
RSA_PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIICWwIBAAKBgQC7FX13tMFpOChD4C6NuxrNrHzN2JgpDrHBma3rrwyrj1Fmmoks
nRuf0fKAvpdVrZHQEQMIDgNBpPkAkolDzB8kxAHN8Sgj/9qCRhIms+TRUAj7utLc
2yMkE52wUI2XP4fqlPpAKB3kzghBlnzGzUBuB2QQ4elub37zsGPrJnAVzwIDAQAB
AoGALEqAq0PoXDw20Cb1bomC5Xl2DJfAIkw/yhlTgw4svjsOZu+kFSNWxGYEdvVo
R5jxgeRdJt2GaNahOsD2bU4YewiLoqhbKeTe1rJ05WCAJ9HDicw0u+ppLZF63IEz
27a3PW2rjMWL1DFbn7uM9YzKLxCQh9dUH9h3lnUT1nd9H20CQQDQcfsCQ4aAQnCn
HhSVsSUi/eTD8N3/1rvS41g5Dxuwvl7JdbsRhvo2MhErci+aDI+ul27tBlbT/q/X
dcxzsBGTAkEA5cPtKvApLOs1l+5n6NVQbD9cCTrYEmW+JbX/KGAd0FuKaRbn0ggq
d+V7mIcWQFUcBLUY9EkQt6JOFSpZ4ITAVQJAFKoICUxqbBKqGlcoEULzfImRAT/C
slc2XYy+NUHjK91jhjNOrUklSvQhsZ3rTClMoTFQBN1pBDEue3ypHRrqUwJAYWdw
+L39Rqyj+Le510vvHySxGLyYcxwswwHnnK86lGTqRWjPeAu8LT3c6qmB9l3eVeSM
IquC6cZlwbVFitfcTQJANpj2Sac5UMN31to4edMOpH54XtjxR4nbAM/+tnBSt+Zc
lLTWvVZ+RFzcSA6dw6wCTraAXT1fy5wQ8idwPa2vkA==
-----END RSA PRIVATE KEY-----"""

AES_MESSAGES = {
    "basic": (
        "oXA6vLTOIiGfJPWvsvLg+OKLvAOX+ZNjwGE+paJ8zTQxNzk4NjI3MzAzLjQ2NDE1MQ8PDw8PDw8P"
        "Dw8PDw8PD9pJj+t4fAWIuM+KMqUN4TYepoHaiCGBVqgk8SgrAWfsKwm7rQ18eYdfZMCBnL7oL+J6"
        "/PumImsktiKwH2mYMYYhFh8pMEYMUe8+f46dNLxaAMCwgS1iIMaitOL07BzysdmVztZ7zPczzk5n"
        "Eu73mLiaGAd5jdbR1GntXbWyGSkNXncJwVn5/4dM6kb1iN48swvvBrt0uB99ZgZn7cSB0YO04aNY"
        "1Of+32gtaBHK5VY/DDJpNZwaZWcq10gAWilasi8QoFuEUM60pKnFUgxTb95EK3LiZ7JPetaaOH66"
        "FiGhCDclaDkIM7le8RD+ECLarWWDMiZK6mDcWEZKu4pCf4zS4gdIqHTvK5uQo2+ee1ZTXmPcJfbX"
        "JDaIt3jIwac79sO2UsOvMyBHoQ5DRYYAYN6NuGFOtac1eNAw3XgOoK46a8mASo6BQiX/odgGU9Gj"
        "wTPhCD8c8Mno0MhozGnhHqHdgVnW4jH5uzspCGt5cIhgwQBQqjittTS91f3iYoe+OYj6sNjh+yD1"
        "4gQazzqpC5hTwsE4I4/QXpqp8QrCgyGhNftK+ejMEPhE8djDJcVtUN8csR/yPWYCZY74/3gTjTCe"
        "9MItSZmUTypAqY3zuwSkHKs0LnsUkwpqSHj2wQxIsbb374KNhKGwlTzt1brx4fM1pu72KO2qk/AO"
        "HF8zS3Md6P6qisDXt9jxpMjiTd8VGfvZwDn7Qmge7zkiBvQSoxKz14ws/yDjtg=="
    ),
    "license": (
        "62TRPfKOi7/lT5GoEZXVSFzwrBBci4tLwwDcyfZMGcAxNzk4NjI3MzAzLjQ2NTIzOQ8PDw8PDw8P"
        "Dw8PDw8PD0iC0BmAuFj7x2rVg8esVvdl9o3qiXDlyvoxilw8/UJhFVPd+Yyh/k2QQAZVZTNZuewN"
        "5kuhJNhix41h+yD41BDwxZ+S9SJiOFFuI79hPK3lTIwLLkRhNgjhzvQfEQxTS7bPOK4DbLxqWMvv"
        "dLD8ifs0wdy19GPexX9+E2InW5zGwqjQaR3kS5VdLNWD+/n5IW0UKTCYtikqQqQyt0A+tvMQzMSQ"
        "bm7r9yZ6hUn/xcmrwoawduPWv+Ug72BzU4Wi4eJ3ZIaKb8pCiGrdvzFTyUFyICW0z5BVw8E2Sp6c"
        "RBBSASqaHD9K815sr6U+GLT+tTmNDLQHlT3+PIhijrWPnxTH7gbz//KDAgffWVG2SJBlCQkWbPzP"
        "Ehkzu01GirU79cITIsIi2wMpB0B1"
    ),
    "enum": (
        "4KVrOIAgkoQS27Y4TWowzpVS7t+F+OSaJzjJmi969QExNzk4NjI3MzAzLjQ2NjAwNQ8PDw8PDw8P"
        "Dw8PDw8PD0AKwhRE0Wfwf+hMANkQeEL1GZ/taKnNPs6EPAvIvMc1C5Si8M+uZBnvDvpJeA=="
    ),
    "dataclass": (
        "R3PEBveWZUmNwyJCrfW3CWdWDhOms4ANcsMSp5XnLGIxNzk4NjI3MzAzLjQ2NjYxNA8PDw8PDw8P"
        "Dw8PDw8PDwJB8fzDZ3zitMeafGi1F3zSa8pjhvOY9nGp7bA+W8jqVpogxCg9ddx0LAWZNdMY2Dox"
        "9ks24cQ="
    ),
    "slots": (
        "Mf9MnxDZe2VHbeCP0dF9zQwg5vTN58BVJ8lxVtKqhmwxNzk4NjI3MzAzLjQ2NzMyOQ8PDw8PDw8P"
        "Dw8PDw8PD94xAOKi6/sovxStm+zfvMsBRdFhdshhqEjqkXIhzlwg+d/0VKmIAYRSR/aLJY2P25qA"
        "Evpw"
    ),
    "list_class": (
        "gTjs9aShp0w6rRlNfWayYBxJKZdB+HBxXCWcUIdY9G0xNzk4NjI3MzAzLjQ2Nzk2NA8PDw8PDw8P"
        "Dw8PDw8PD5tbPCfzWKvreiAXrTvW9kowCcGxGEjsYcFd0Vy6wj6XyD0QAa3y9MwBpj2i"
    ),
    "dict_class": (
        "ffMzVWG5bibXbM2lWsMK8TPCyoiX196fDrdjlJkqPTkxNzk4NjI3MzAzLjQ2ODM4Nw8PDw8PDw8P"
        "Dw8PDw8PD6ExtHNFaFTYMMczG7moseVQaWy+IdZeTh3NsR86MU+tGln2BDeOEh4+wwnjFU4="
    ),
}

RSA_MESSAGES = {
    "basic": (
        "J/RmZHmG8H+XyGQpGfF0ePY35YWu+EN1htUu1Cm/GTJTc3bFSB33rlz3EZkHj61m/t5uwmMgFwx+"
        "g1ZNHPywZ0i/mpz4Wc4floW+19PFiKNmGe7EFdhe5eEGLMu0I4VCf4ks+g5ZjjDR0+1WLoPMAQcR"
        "r8O1x9ee8deL6MIXMEgUyb6J724P48GxGd2YVNsT3SzHk3Gbdd139CelBUVeojE3OTg2MjczMDMu"
        "NDcwMjQyDw8PDw8PDw8PDw8PDw8PBF3q30CKWQ5VVwWU/yR07HpwU65zDQrrpfkUC5eTbYIJu2nE"
        "Kcq4Pm7qnxVE3EwutLrHwi9TNGgO/VHhlHJVjHl2Xzj1WXX/S9mf5eP1B+K1NGk8OWYJ8R+5Yh4f"
        "1+faKuyh5etYP0Da/50DLpGQSnjuVO2fofk1Hr9RnxmphwIgN9z8JytVcvvDTQtpvKv2A0I8qcrj"
        "xIOgfyGJrDr5F5Ph3vU1d0FINQmENnHD1XN9JY7UDhT2aNC86zz/Lb9IGKDE47WulsYkF3/sHMiW"
        "lFdFu5Xg5HeeFEK6hfwuBKD7BhAbBhGITFkOf8U29z6ysE9iRdAd8rd/3JPSsyQSdeRTDEVUlF6o"
        "0ul6Dh7EHz1HrAoCP27xZP1xyBm+UA2PfdiezBQcchxvv2AZGbY3p4zzXzFm1VKIHSJf3a7kbpx9"
        "atTYB2/ljy1qqDEpRoa3/JmHt0QsM2LGM1mp9V6T6P9vGprsZRtbbxTDMRY/spJgLzZzx3vFRqfs"
        "Tbrdt0lpDsuGzqk+SVHnRfpPEBwWWknfategWC6tR+BFudQNID9Gmd7qsL3FyYu/JURZxbKvPug7"
        "gYAp8by+ZBdFLvEB9XEDI47Z+Q3Y5RjlxZrrFc6ndSe9jRKb0GRqt+Sd/zTb9TbUR5UyQeXrzp+V"
        "1ORtPjjRKjeAZvD+wYE/RNaQTOAeePdZbXGijfjGO//COyOniNztzQty7rDKlzZO3dP/BwXcjoGP"
        "LmpW"
    ),
}

# 1.2.4 could write this message, but not read it
RSA_1025_PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIICXQIBAAKBgQFX92bBY19kSoZ/F9o/dKQlkBgJgkDusngIACnPfE9tURUL74RQ
xTCeI3xmbQ3C+osHwPSY9oRHveu7SBhzdp8a5z/xXNVo1imL3yWB4Gs9BkkqlYg8
mEPwLaZ4KVDT2+ukvbGMMEhzq+HGz6r9TXjy85ZMjuAVgFpL+YeVtEB0wQIDAQAB
AoGAHb4r6X8RSZfUJ3tFiQUqCIF8Qp47xSgzjuWMt/9U0uwW+NA+TcmvWY1R/X1i
mkCV8xaxT+TJLXbzwl8KljlkqnTMP8uHHpIQ+hmBHZB3Pxs0gRSf95T+SJhaxWnn
Ez0ZdeDyV1TidNRD7krUzTNn11ZncRpE1z/ap+NV7ypwgJECQQDKvxJ/x0C8FtLN
+ofFFkcex80FHVzvXvYWBwnO923qaKwgPjE8TsPrT14sEYn1Dr7UmdzFcqnxNdkY
k4SdJ5CFAkEBslAlevEPbbXWizfCEKJc1cUF4DzJey9C4jX17yzClkYrDkjsrG36
E2Ln54leA5OYK4JaqJavg6wpm3BcyN8GDQJAFhXYSwkGeTa3Qe7PiV2S47x6DduT
+xNKFT4xCFWVqJo8XcrIjDw8RU7BAGXstEAl83zLOsrxzi/CdVXkdUYRDQJBAIsR
QL8aGz+c/yK66ugapTFKEjSYIkfQfVEjyCkaowAtXbIIRch8upukiu9HvBPXGd2s
sszS20aFRRlhpEQpra0CQQCN4yOoYGiMFkJY6rVKepZn5ivv9L+KUf+z3JXUbhxi
hgYlFAJsoJfneyyzbHYNQSSoeddw3H/g93W4F00iincX
-----END RSA PRIVATE KEY-----"""

RSA_1025_MESSAGE = (
    "ALDxFTxxVyCiIRr1ak5EdtXNEYiIsv8bDF2NkOE6DDLhoZoBqFV/Rs7yiJbnOFYVuSHIEYITpOsh"
    "oJdTg/E7opVaQO7tXKhtMgcrf3df1JKw7455CMsO29uHwqqVP9vssFss6Z5HaXTYe8N8hJ65O1GS"
    "Kud9/nj1rI20emTRFa09PWPP9GMAyAf5ZEqafPh3x7+XN930kCDgYlVuu9deVPsxNzk4NjUzNTcx"
    "Ljc4NzAzOQ8PDw8PDw8PDw8PDw8PD0qsxRh1aPLLLPvcTOcOkHLwT/45/XevUzo2uohC"
)
