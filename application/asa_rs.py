"""Systematic Reed–Solomon erasure code over GF(256), Cauchy generator.
Not cryptography. Authenticated shard hashes identify erasures. No third-party
runtime dependency. Field polynomial x^8+x^4+x^3+x^2+1 (0x11d).
"""
from functools import lru_cache

def mul(a,b):
    n=0
    while b:
        if b&1:n^=a
        b>>=1;a<<=1
        if a&256:a^=0x11d
    return n

def inv(a):
    if not a:raise ValueError('singular GF matrix')
    n=1
    for _ in range(254):n=mul(n,a)
    return n

@lru_cache(maxsize=256)
def table(a):return bytes(mul(a,i) for i in range(256))

def row(i,k):
    if i<k:return [int(i==j) for j in range(k)]
    return [inv((i-k)^(16+j)) for j in range(k)]

def combine(coefs,shards):
    n=len(shards[0]);v=0
    for c,s in zip(coefs,shards):
        if c:v^=int.from_bytes(s if c==1 else s.translate(table(c)),'big')
    return v.to_bytes(n,'big')

def encode(data,k,r):
    if not (1<=k<=8 and 0<=r<=4):raise ValueError('Unsupported erasure parameters')
    n=(len(data)+k-1)//k; padded=data.ljust(n*k,b'\0');ss=[padded[i*n:(i+1)*n] for i in range(k)]
    return ss+[combine(row(i,k),ss) for i in range(k,k+r)]

def recover(shards,k,r):
    good=[i for i,s in enumerate(shards) if s is not None][:k]
    if len(good)<k:raise ValueError('Too many damaged shards')
    if all(s is not None for s in shards[:k]):return list(shards[:k])
    m=[row(i,k)+[int(j==q) for q in range(k)] for j,i in enumerate(good)]
    for col in range(k):
        p=next(i for i in range(col,k) if m[i][col]);m[p],m[col]=m[col],m[p]
        c=inv(m[col][col]);m[col]=[mul(c,x) for x in m[col]]
        for j in range(k):
            if j!=col and m[j][col]:
                c=m[j][col];m[j]=[a^mul(c,b) for a,b in zip(m[j],m[col])]
    return [combine(q[k:],[shards[i] for i in good]) for q in m]
