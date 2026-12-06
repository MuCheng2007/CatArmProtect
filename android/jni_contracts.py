"""Explicit fixed JNI table signatures; jsize/jboolean use machine-word carriers."""
JNI_SIGNATURES = {
    4: (('pointer',), 'u64'),                  # GetVersion
    17: (('pointer',), 'void'),                # ExceptionClear
    168: (('pointer', 'pointer'), 'u64'),       # GetStringUTFLength
    169: (('pointer', 'pointer', 'pointer'), 'pointer'),  # GetStringUTFChars
    170: (('pointer', 'pointer', 'pointer'), 'void'),     # ReleaseStringUTFChars
    171: (('pointer', 'pointer'), 'u64'),       # GetArrayLength
    184: (('pointer', 'pointer', 'pointer'), 'pointer'),  # GetByteArrayElements
    192: (('pointer', 'pointer', 'pointer', 'u64'), 'void'), # ReleaseByteArrayElements
    228: (('pointer',), 'u64'),                # ExceptionCheck
}
