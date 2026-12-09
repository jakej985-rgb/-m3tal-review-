Future<void> open(BuildContext context) async {
  await load();
  if (!context.mounted) return;
  Navigator.of(context).pushNamed('/next');
}
