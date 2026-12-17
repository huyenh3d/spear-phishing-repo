"""Three-class inference for bami3label_final.ipynb."""
import json
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Lock

import torch
from fastapi import FastAPI
from pydantic import BaseModel, Field
from transformers import AutoModelForSequenceClassification, AutoTokenizer
from preprocess import normalize_urls, serialize

MODEL_ROOT = Path(__file__).resolve().parent / 'models' / 'bamibert_3class_7features_3epochs'
DOMAIN_ANALYZER_ROOT = Path(__file__).resolve().parents[1] / 'domain_url_analyzer_v1' / 'domain_url_analyzer_v1'
DOMAIN_REFERENCES = Path(__file__).resolve().parent / 'protected_domains.json'
DEVICE = os.getenv('BAMIBERT_DEVICE', 'cpu')
LABELS = {'legit': 0, 'phishing': 1, 'spear_phishing': 2}

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Reuse the offline PSL/Unicode-skeleton/typosquatting analyzer. Passing no
    # data_dir is intentional: this loads no blacklist, popularity, or CSV data.
    sys.path.insert(0, str(DOMAIN_ANALYZER_ROOT))
    from analyzer import Analyzer
    app.state.domain_analyzer = Analyzer(DOMAIN_REFERENCES)
    experiment = json.loads((MODEL_ROOT / 'experiment.json').read_text(encoding='utf-8'))
    model_path = MODEL_ROOT / 'model'
    app.state.tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(
        model_path, local_files_only=True, use_safetensors=True).to(DEVICE).eval()
    if model.config.label2id != LABELS or experiment['label2id'] != LABELS:
        raise ValueError('Model label mapping does not match the notebook')
    app.state.model = model
    app.state.experiment = experiment
    app.state.lock = Lock()
    yield
    app.state.model = None
    app.state.domain_analyzer.close()

app = FastAPI(title='BamiBERT - 3 classes / 7 features', lifespan=lifespan)

class Sender(BaseModel):
    name: str = ''
    email: str = ''

class Recipients(BaseModel):
    to: list[str] = Field(default_factory=list)

class Link(BaseModel):
    text: str = ''
    href: str = ''
    raw_href: str = ''
    domain_url: str | None = None

class EmailPayload(BaseModel):
    sender: Sender = Field(default_factory=Sender)
    recipients: Recipients = Field(default_factory=Recipients)
    subject: str = ''
    body: str = ''
    urls: list[Link] = Field(default_factory=list)
    domain_url: list[str] = Field(default_factory=list)
    attachments: list[str] = Field(default_factory=list)

    def features(self):
        # Normalize and deduplicate URLs before serialization/tokenization.
        return {'from_name': self.sender.name, 'sender_email': self.sender.email,
                'to': ' '.join(self.recipients.to), 'subject': self.subject, 'body': self.body,
                'urls': ' '.join(normalize_urls(link.href for link in self.urls)),
                'attachments': ' '.join(self.attachments)}

    def domain_urls(self):
        """Return unique extracted URL hostnames for display in the extension."""
        values = self.domain_url or [link.domain_url for link in self.urls]
        return list(dict.fromkeys(value.lower().rstrip('.') for value in values if value))

@app.get('/health')
def health():
    return {'status': 'ok', 'model': 'bamibert-3class-7features', 'device': DEVICE,
            'loaded': app.state.model is not None}

@app.post('/predict')
def predict(email: EmailPayload):
    exp = app.state.experiment
    # Preserve extracted URL hostnames for display, without comparing them with
    # local threat-intelligence/reference datasets or changing model features.
    domain_urls = email.domain_urls()
    domain_analysis = []
    seen_hosts = set()
    for link in email.urls:
        inspected = app.state.domain_analyzer.analyze(link.raw_href or link.href or link.domain_url or '')
        host = inspected.get('host_ascii') or link.domain_url or link.href
        if host and host not in seen_hosts:
            seen_hosts.add(host)
            domain_analysis.append(inspected)
    text = serialize(email.features(), exp['mask_addresses'], exp['mask_metadata_addresses'])
    with app.state.lock, torch.inference_mode():
        inputs = app.state.tokenizer(text, truncation=True, max_length=exp['max_len'], return_tensors='pt')
        inputs = {key: value.to(DEVICE) for key, value in inputs.items()}
        probabilities = torch.softmax(app.state.model(**inputs).logits, dim=-1)[0].cpu().tolist()
    scores = {label: probabilities[index] for label, index in LABELS.items()}
    label = max(scores, key=scores.get)
    return {'label': label, 'model_label': label, 'class_scores': scores,
            'risk_score': 100 * (scores['phishing'] + scores['spear_phishing']),
            'domain_url': domain_urls,
            'domain_analysis': domain_analysis,
            'model_version': 'bamibert-3class-7features'}
