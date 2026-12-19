# External Research & Training Datasets

Large public corpora are **not bundled** inside this repository to respect dataset licenses and keep the repository lightweight.

## Recommended Open-Source Sources

| Dataset | Focus | Source URL | Notes / Licensing |
| --- | --- | --- | --- |
| Enron Email Corpus | Legitimate corporate baseline | https://www.cs.cmu.edu/~enron/ | Research/public distribution; verify CMU notice. |
| Nazario Phishing Corpus | Real-world phishing `.mbox`/`.eml` | https://monkey.org/~jose/phishing/ | Academic/research use; check current terms before redistribution. |
| Apache SpamAssassin Corpus | Spam / Ham RFC 5322 messages | https://spamassassin.apache.org/old/publiccorpus/ | Public research corpus. |
| Digital Corpora | Forensic case email scenarios | https://digitalcorpora.org/ | Verify individual scenario license terms. |
| CEAS 2008 / Kaggle Phishing Datasets | Labeled CSV/JSON collections | https://www.kaggle.com/datasets | Verify dataset license (often CC0 / CC BY 4.0). |

## Import Format

Place downloaded datasets in `data/datasets/raw/` (gitignored) or upload them manually on the **Dataset & Model** page. Supported formats:
- `.csv` with columns such as `from`, `subject`, `body`, `reply_to`, `return_path`, `spf`, `dkim`, `dmarc`, `received`, `attachments`, and `label` (`phishing`/`legitimate` or `1`/`0`).
- `.json` (array of email objects or `{"emails": [...]}`).
- `.eml` (labeled single message).

## Synthetic Demonstration Dataset

For offline pipeline verification and live academic demonstrations, the application can generate `synthetic_demo_training_dataset.csv` (160 unique balanced synthetic messages). Metrics from synthetic data must **not** be presented as real-world detection benchmarks.
