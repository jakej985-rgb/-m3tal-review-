CREATE FUNCTION public.admin_fn()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  NULL;
END;
$$;
