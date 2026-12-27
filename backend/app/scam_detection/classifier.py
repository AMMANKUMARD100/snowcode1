"""ONNX Runtime inference wrapper for `shravan37/kavach-scam-classifier`.

Per the official model card:
- Tokenizer: `sentencepiece.bpe.model` with XLM-R IDs:
    `<s>` = 0, `</s>` = 2, `<unk>` = 3, SentencePiece id + 1.
- Inputs: `input_ids`, `attention_mask` (int64, max 128 tokens)
- Output: `logits` [batch, 2], index 1 = scam
- Default decision threshold: 0.35 (best F1 on validation)
"""

import time
from typing import Any, Dict, List

import numpy as np

from app.scam_detection.model_loader import KavachModelLoader

MAX_SEQ_LENGTH = 128
XLM_R_BOS_ID = 0
XLM_R_EOS_ID = 2
XLM_R_UNK_ID = 3


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    exp = np.exp(shifted)
    return exp / np.sum(exp, axis=-1, keepdims=True)


def encode_xlmr_sentencepiece(
    tokenizer: Any,
    text: str,
    max_length: int = MAX_SEQ_LENGTH,
) -> tuple[np.ndarray, np.ndarray]:
    """Encode text using SentencePiece with exact XLM-R token ID mapping."""
    unk_sp_id = tokenizer.unk_id()
    sp_ids: List[int] = tokenizer.EncodeAsIds(text)

    # Convert SentencePiece IDs to XLM-R IDs
    xlmr_ids: List[int] = [
        XLM_R_UNK_ID if pid == unk_sp_id else (pid + 1)
        for pid in sp_ids
    ]

    # Truncate leaving room for <s> and </s>
    inner_max = max_length - 2
    if len(xlmr_ids) > inner_max:
        xlmr_ids = xlmr_ids[:inner_max]

    token_ids = [XLM_R_BOS_ID] + xlmr_ids + [XLM_R_EOS_ID]
    attention = [1] * len(token_ids)

    input_ids = np.asarray([token_ids], dtype=np.int64)
    attention_mask = np.asarray([attention], dtype=np.int64)
    return input_ids, attention_mask


class KavachOnnxClassifier:
    """Runs actual ONNX Runtime inference using the loaded Kavach Scam Classifier."""

    def __init__(self, loader: KavachModelLoader) -> None:
        self.loader = loader

    def predict(self, text: str) -> Dict[str, Any]:
        """Run inference and return scam probability, confidence, label, and latency."""
        if not self.loader.loaded or self.loader.session is None or self.loader.tokenizer is None:
            raise RuntimeError(
                self.loader.load_error or "Kavach Scam Classifier model is not loaded."
            )

        t0 = time.perf_counter()
        input_ids, attention_mask = encode_xlmr_sentencepiece(
            self.loader.tokenizer,
            text,
            max_length=MAX_SEQ_LENGTH,
        )

        feed: Dict[str, np.ndarray] = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }
        outputs = self.loader.session.run(None, feed)
        logits = np.asarray(outputs[0], dtype=np.float64)
        probs = _softmax(logits)[0]

        legit_prob = float(probs[0])
        scam_prob = float(probs[1])
        # Confidence is distinct from scam probability: it reflects how far the model leans toward its chosen class.
        confidence_score = float(max(legit_prob, scam_prob))
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        threshold = float(self.loader.threshold)
        # Keep model's 0.35 threshold centered with a narrow UNCERTAIN band for borderline scores
        uncertain_low = max(0.0, threshold - 0.10)   # 0.25
        uncertain_high = min(1.0, threshold + 0.10)  # 0.45

        if scam_prob >= uncertain_high:
            classification = "SCAM"
        elif scam_prob < uncertain_low:
            classification = "LEGITIMATE"
        else:
            classification = "UNCERTAIN"

        raw_model_label = "SCAM" if scam_prob >= threshold else "LEGITIMATE"

        return {
            "classification": classification,
            "raw_model_label": raw_model_label,
            "scam_probability": round(scam_prob, 6),
            "scam_probability_percent": round(scam_prob * 100.0, 2),
            "legitimate_probability": round(legit_prob, 6),
            "confidence_score": round(confidence_score, 6),
            "confidence_percent": round(confidence_score * 100.0, 2),
            "probability_calibration_note": (
                "Raw softmax score from ONNX logits (not Platt/temperature-calibrated). "
                "Scam probability is P(class=scam); confidence score is max(P(scam), P(legitimate))."
            ),
            "decision_threshold": threshold,
            "token_count": int(input_ids.shape[1]),
            "inference_latency_ms": latency_ms,
            "model_name": self.loader.repo_id,
            "framework": "onnxruntime",
        }
