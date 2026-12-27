"""Singleton loader for the pretrained Hugging Face ONNX model `shravan37/kavach-scam-classifier`."""

import json
import logging
from pathlib import Path
import threading
import time
from typing import Any, Dict, Optional

from app.config import get_settings

logger = logging.getLogger("kavachupi.scam_detection")

DEFAULT_MODEL_CACHE_DIR = (
    Path(__file__).resolve().parent.parent.parent / "ml_models" / "kavach_scam_classifier"
)

ONNX_FILENAME = "kavach.int8.onnx"
TOKENIZER_FILENAME = "sentencepiece.bpe.model"
METRICS_FILENAME = "metrics.json"


class KavachModelLoader:
    """Thread-safe singleton loader caching ONNX Runtime session and SentencePiece tokenizer."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.session: Any = None
        self.tokenizer: Any = None
        self.loaded: bool = False
        self.load_error: Optional[str] = None
        self.load_time_ms: Optional[float] = None
        self.repo_id: str = get_settings().SCAM_MODEL_REPO_ID
        self.model_dir: Optional[Path] = None
        self.threshold: float = get_settings().SCAM_MODEL_THRESHOLD
        self.metrics_meta: Dict[str, Any] = {}
        self.input_names: list[str] = []
        self.output_names: list[str] = []

    def _resolve_model_dir(self) -> Path:
        settings = get_settings()
        if settings.SCAM_MODEL_DIR and settings.SCAM_MODEL_DIR.strip():
            return Path(settings.SCAM_MODEL_DIR.strip())
        return DEFAULT_MODEL_CACHE_DIR

    def _download_if_missing(self, target_dir: Path) -> None:
        settings = get_settings()
        onnx_path = target_dir / ONNX_FILENAME
        tok_path = target_dir / TOKENIZER_FILENAME
        metrics_path = target_dir / METRICS_FILENAME

        if onnx_path.exists() and tok_path.exists():
            return

        if not settings.SCAM_AUTO_DOWNLOAD:
            raise FileNotFoundError(
                f"Model files not found in {target_dir} and SCAM_AUTO_DOWNLOAD is disabled."
            )

        from huggingface_hub import hf_hub_download

        target_dir.mkdir(parents=True, exist_ok=True)
        for filename in (ONNX_FILENAME, TOKENIZER_FILENAME, METRICS_FILENAME):
            if not (target_dir / filename).exists():
                logger.info("Downloading %s from %s...", filename, self.repo_id)
                hf_hub_download(
                    repo_id=self.repo_id,
                    filename=filename,
                    local_dir=str(target_dir),
                )

    def load(self, force_reload: bool = False) -> bool:
        """Load the pretrained ONNX model and SentencePiece tokenizer once."""
        with self._lock:
            if self.loaded and not force_reload:
                return True

            start = time.perf_counter()
            self.load_error = None
            settings = get_settings()
            self.repo_id = settings.SCAM_MODEL_REPO_ID
            self.threshold = settings.SCAM_MODEL_THRESHOLD

            try:
                import onnxruntime as ort
                import sentencepiece as spm

                target_dir = self._resolve_model_dir()
                self._download_if_missing(target_dir)

                onnx_path = target_dir / ONNX_FILENAME
                tok_path = target_dir / TOKENIZER_FILENAME
                metrics_path = target_dir / METRICS_FILENAME

                if not onnx_path.exists():
                    raise FileNotFoundError(f"Missing ONNX model file: {onnx_path}")
                if not tok_path.exists():
                    raise FileNotFoundError(f"Missing tokenizer file: {tok_path}")

                sess_options = ort.SessionOptions()
                sess_options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

                self.session = ort.InferenceSession(
                    str(onnx_path),
                    sess_options=sess_options,
                    providers=["CPUExecutionProvider"],
                )
                self.input_names = [i.name for i in self.session.get_inputs()]
                self.output_names = [o.name for o in self.session.get_outputs()]

                tokenizer = spm.SentencePieceProcessor()
                tokenizer.Load(str(tok_path))
                self.tokenizer = tokenizer

                if metrics_path.exists():
                    try:
                        self.metrics_meta = json.loads(metrics_path.read_text(encoding="utf-8"))
                        if "threshold" in self.metrics_meta:
                            self.threshold = float(self.metrics_meta["threshold"])
                    except Exception:
                        self.metrics_meta = {}

                self.model_dir = target_dir
                self.loaded = True
                self.load_time_ms = round((time.perf_counter() - start) * 1000.0, 2)
                logger.info(
                    "Loaded Kavach Scam Classifier (%s) via ONNX Runtime in %.1f ms",
                    self.repo_id,
                    self.load_time_ms,
                )
                return True
            except Exception as exc:
                self.loaded = False
                self.session = None
                self.tokenizer = None
                self.load_error = str(exc)
                logger.error("Failed to load Kavach Scam Classifier: %s", exc)
                return False

    def health(self) -> Dict[str, Any]:
        return {
            "status": "ready" if self.loaded else "unavailable",
            "model_loaded": self.loaded,
            "model_name": self.repo_id,
            "framework": "onnxruntime",
            "model_file": ONNX_FILENAME,
            "tokenizer_file": TOKENIZER_FILENAME,
            "max_tokens": 128,
            "decision_threshold": self.threshold,
            "supported_languages_claimed": ["en", "hi", "mr", "hinglish"],
            "load_time_ms": self.load_time_ms,
            "load_error": self.load_error,
        }


# Process-wide singleton instance
model_loader = KavachModelLoader()
