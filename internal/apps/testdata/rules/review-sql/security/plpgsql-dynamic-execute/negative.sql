CREATE FUNCTION public.dyn_exec(tbl text, row_id uuid)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  EXECUTE format('DELETE FROM %I WHERE id = $1', tbl) USING row_id;
END;
$$;
