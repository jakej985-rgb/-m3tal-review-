CREATE FUNCTION public.dyn_exec(tbl text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  EXECUTE 'DELETE FROM ' || tbl;
END;
$$;
