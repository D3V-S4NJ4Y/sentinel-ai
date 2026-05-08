"""
SENTINEL-AI CNN+BiLSTM+Attention Architecture
===============================================
Standalone model builder that exactly replicates the architecture
trained in the CICIDS2017 notebook.

This module is used by:
  - scripts/export_model.py   → to rebuild and save the model
  - model_manager.py          → to reconstruct if weights-only file found
  - training/trainer.py       → to create a fresh model for retraining

Architecture Summary:
  Input: (batch, 65, 1)
    → Conv1D(128, k=3, relu)
    → Conv1D(256, k=3, relu)
    → MaxPooling1D(2)
    → SpatialDropout1D(0.2)
    → BiLSTM(128, return_sequences=True)   → output: (batch, 32, 256)
    → MultiHeadAttention(4 heads, key_dim=64)
    → Residual Add
    → GlobalAveragePooling1D
    → Dense(128, relu)
    → Dropout(0.4)
    → Dense(8, softmax)

Total params: ~2.1M
"""

from __future__ import annotations

from typing import Optional


def build_cnn_bilstm_attention(
    num_features: int = 65,
    num_classes: int = 8,
    cnn_filters_1: int = 128,
    cnn_filters_2: int = 256,
    kernel_size: int = 3,
    pool_size: int = 2,
    spatial_dropout_rate: float = 0.2,
    bilstm_units: int = 128,
    num_attention_heads: int = 4,
    attention_key_dim: int = 64,
    dense_units: int = 128,
    dropout_rate: float = 0.4,
    l2_reg: float = 1e-4,
    learning_rate: float = 1e-4,
    compile_model: bool = True,
) -> object:
    """
    Build and optionally compile the CNN+BiLSTM+Attention model.

    Args:
        num_features:         Number of input features (default 65 after selection).
        num_classes:          Number of output classes (default 8 for CICIDS2017).
        cnn_filters_1:        Filters in first Conv1D layer.
        cnn_filters_2:        Filters in second Conv1D layer.
        kernel_size:          Convolution kernel size.
        pool_size:            MaxPooling pool size.
        spatial_dropout_rate: SpatialDropout rate after pooling.
        bilstm_units:         BiLSTM units (total output = 2x this).
        num_attention_heads:  Number of attention heads.
        attention_key_dim:    Key dimension for each attention head.
        dense_units:          Units in the classification dense layer.
        dropout_rate:         Dropout rate before output.
        l2_reg:               L2 regularization coefficient.
        learning_rate:        Adam optimizer learning rate.
        compile_model:        Whether to compile the model after building.

    Returns:
        A compiled (or uncompiled) tf.keras.Model instance.

    Raises:
        ImportError: If TensorFlow is not installed.
    """
    try:
        import tensorflow as tf
        from tensorflow.keras import layers, regularizers, Model  # type: ignore
    except ImportError as exc:
        raise ImportError(
            "TensorFlow is required. Install with: pip install tensorflow>=2.15.0"
        ) from exc

    l2 = regularizers.l2(l2_reg)

    # ── Input ─────────────────────────────────────────────────────────────────
    inputs = layers.Input(shape=(num_features, 1), name="input")

    # ── CNN Block ─────────────────────────────────────────────────────────────
    x = layers.Conv1D(
        filters=cnn_filters_1,
        kernel_size=kernel_size,
        padding="same",
        activation="relu",
        kernel_regularizer=l2,
        name="conv1",
    )(inputs)

    x = layers.Conv1D(
        filters=cnn_filters_2,
        kernel_size=kernel_size,
        padding="same",
        activation="relu",
        kernel_regularizer=l2,
        name="conv2",
    )(x)

    x = layers.MaxPooling1D(pool_size=pool_size, padding="same", name="pool")(x)
    x = layers.SpatialDropout1D(rate=spatial_dropout_rate, name="spatial_drop")(x)

    # ── BiLSTM ────────────────────────────────────────────────────────────────
    x = layers.Bidirectional(
        layers.LSTM(bilstm_units, return_sequences=True),
        name="bilstm",
    )(x)

    # ── Multi-Head Attention ──────────────────────────────────────────────────
    attn_out = layers.MultiHeadAttention(
        num_heads=num_attention_heads,
        key_dim=attention_key_dim,
        name="mha",
    )(x, x)

    # Residual connection
    x = layers.Add(name="residual_add")([x, attn_out])

    # ── Pooling ───────────────────────────────────────────────────────────────
    x = layers.GlobalAveragePooling1D(name="gap")(x)

    # ── Classification Head ───────────────────────────────────────────────────
    x = layers.Dense(
        dense_units,
        activation="relu",
        kernel_regularizer=l2,
        name="dense",
    )(x)
    x = layers.Dropout(rate=dropout_rate, name="dropout")(x)

    outputs = layers.Dense(num_classes, activation="softmax", name="softmax")(x)

    # ── Assemble ──────────────────────────────────────────────────────────────
    model = Model(
        inputs=inputs,
        outputs=outputs,
        name="CNN_BiLSTM_Attn_CIC2017",
    )

    if compile_model:
        model.compile(
            optimizer=tf.keras.optimizers.Adam(learning_rate=learning_rate),
            loss="sparse_categorical_crossentropy",
            metrics=["accuracy"],
        )

    return model


def get_model_summary(model: object) -> str:
    """Return model summary as a string."""
    lines: list[str] = []
    model.summary(print_fn=lambda x: lines.append(x))  # type: ignore[union-attr]
    return "\n".join(lines)
