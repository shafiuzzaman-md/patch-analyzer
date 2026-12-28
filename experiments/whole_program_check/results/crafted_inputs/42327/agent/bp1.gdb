break pdf_deref.c:560
commands
printf "ENTRY csn=%ld xref_size=%ld obj=%ld gen=%ld\n", entry->u.compressed.compressed_stream_num, ctx->xref_table->xref_size, obj, gen
printf "ENTRY entry_objnum=%ld entry_free=%d entry_compressed=%d\n", entry->object_num, entry->free, entry->compressed
continue
end
