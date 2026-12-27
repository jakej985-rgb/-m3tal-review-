REVOKE ALL ON TABLE public.items FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, UPDATE ON TABLE public.items TO authenticated;
