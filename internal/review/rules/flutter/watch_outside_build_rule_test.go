package flutter

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

func TestWatchOutsideBuild_Riverpod3ProviderFactoriesAllowed(t *testing.T) {
	rule := WatchOutsideBuildRule{}

	cases := []struct {
		name string
		file string
		src  string
	}{
		{
			name: "PR 176 appointments_provider pattern",
			file: "app/lib/features/appointments/data/appointments_provider.dart",
			src: `import 'package:riverpod_annotation/riverpod_annotation.dart';
import '../../../../shared/data/interfaces/appointment_service.dart';
import '../../../../shared/data/org_provider.dart';
import '../../../../shared/core/services/appointment_service_supabase_impl.dart';

part 'appointments_provider.g.dart';

@riverpod
AppointmentService appointmentService(Ref ref) {
  ref.watch(orgIdProvider);
  return AppointmentServiceSupabaseImpl(ref);
}
`,
		},
		{
			name: "PR 176 clients_provider pattern",
			file: "app/lib/features/clients/data/clients_provider.dart",
			src: `import 'package:riverpod_annotation/riverpod_annotation.dart';
import 'package:rxdart/rxdart.dart';
import '../../../../shared/data/interfaces/client_service.dart';
import '../../../../shared/data/org_provider.dart';
import '../../../../shared/core/services/client_service_supabase_impl.dart';

part 'clients_provider.g.dart';

@riverpod
ClientService clientService(Ref ref) {
  ref.watch(orgIdProvider);
  return ClientServiceSupabaseImpl(ref);
}
`,
		},
		{
			name: "Riverpod keepAlive annotation and multi-line params",
			file: "lib/features/auth/auth_provider.dart",
			src: `@Riverpod(keepAlive: true)
AuthService authService(
  Ref ref,
) {
  final orgId = ref.watch(orgIdProvider);
  return AuthService(orgId);
}
`,
		},
		{
			name: "Multi-line Riverpod annotation",
			file: "lib/features/auth/auth_multiline_provider.dart",
			src: `@Riverpod(
  keepAlive: true,
)
AuthService authService(Ref ref) {
  final orgId = ref.watch(orgIdProvider);
  return AuthService(orgId);
}
`,
		},
		{
			name: "Riverpod provider factory with expression arrow body",
			file: "lib/features/org/org_service_provider.dart",
			src: `@riverpod
OrgService orgService(Ref ref) => OrgService(ref.watch(orgIdProvider));
`,
		},
		{
			name: "Provider-family factory with extra parameter",
			file: "lib/features/appointments/data/appointments_family_provider.dart",
			src: `@riverpod
Stream<Appointment?> appointmentDetail(Ref ref, int id) {
  final service = ref.watch(appointmentServiceProvider);
  return service.watchAppointmentById(id);
}
`,
		},
		{
			name: "Provider-family factory with named parameter",
			file: "lib/features/clients/data/clients_named_family_provider.dart",
			src: `@riverpod
Stream<Client?> clientDetail(Ref ref, {required int id}) {
  final service = ref.watch(clientServiceProvider);
  return service.watchClientById(id);
}
`,
		},
		{
			name: "Multiple ref.watch calls inside one provider factory",
			file: "lib/features/clients/data/clients_lifecycle_provider.dart",
			src: `@riverpod
Stream<List<ClientLifecycleEntry>> filteredClientsWithLifecycle(Ref ref) {
  final query = ref.watch(clientSearchQueryProvider);
  final clientService = ref.watch(clientServiceProvider);
  final appointmentService = ref.watch(appointmentServiceProvider);
  return combine(query, clientService, appointmentService);
}
`,
		},
		{
			name: "Generated Riverpod 3 $FunctionalProvider create(Ref ref) factory",
			file: "app/lib/features/appointments/data/appointments_provider.g.dart",
			src: `part of 'appointments_provider.dart';

final class AppointmentServiceProvider
    extends
        $FunctionalProvider<
          AppointmentService,
          AppointmentService,
          AppointmentService
        >
    with $Provider<AppointmentService> {
  AppointmentServiceProvider._() : super(name: r'appointmentServiceProvider');

  @override
  AppointmentService create(Ref ref) {
    final orgId = ref.watch(orgIdProvider);
    return AppointmentServiceImpl(orgId);
  }
}
`,
		},
		{
			name: "Generated Riverpod 3 family provider create(Ref ref) factory",
			file: "app/lib/features/appointments/data/appointments_family.g.dart",
			src: `final class AppointmentDetailProvider
    extends
        $FunctionalProvider<
          AsyncValue<Appointment?>,
          Appointment?,
          Stream<Appointment?>
        >
    with $FutureModifier<Appointment?>, $StreamProvider<Appointment?> {
  @override
  Stream<Appointment?> create(Ref ref) {
    final service = ref.watch(appointmentServiceProvider);
    return service.watchAppointmentById(argument as int);
  }
}
`,
		},
		{
			name: "Media provider precedent (Provider closure + AsyncNotifier build)",
			file: "app/lib/features/media/data/media_providers.dart",
			src: `final mediaStorageServiceProvider = Provider<MediaStorageService>((ref) {
  ref.watch(orgIdProvider);
  return MediaStorageService(api: ref.watch(mediaEdgeApiProvider));
});

final mediaStorageStatusProvider = FutureProvider.autoDispose<StorageStatus>((
  ref,
) {
  ref.watch(orgIdProvider);
  return ref.watch(mediaStorageServiceProvider).storageStatus();
});

class MediaGalleryController extends AsyncNotifier<MediaGalleryState> {
  @override
  Future<MediaGalleryState> build() async {
    final orgId = ref.watch(orgIdProvider);
    final service = ref.watch(mediaStorageServiceProvider);
    return service.load(orgId);
  }
}
`,
		},
		{
			name: "Riverpod annotation with stacked annotation and doc comment",
			file: "lib/features/appointments/data/doc_provider.dart",
			src: `@riverpod
/// Provides the appointment service scoped to the active org.
@Deprecated('Use v2')
AppointmentService appointmentServiceV1(Ref ref) {
  ref.watch(orgIdProvider);
  return AppointmentServiceSupabaseImpl(ref);
}
`,
		},
		{
			name: "PR 182 doc comment before FutureProvider.autoDispose.family",
			file: "app/lib/features/private_documents/data/private_documents_providers.dart",
			src: `/// Auto-disposed, account-scoped list of private documents.
/// Fails closed (returns empty list) unless the signed-in user is shop admin.
final privateDocumentsListProvider = FutureProvider.autoDispose
    .family<List<PrivateDocumentMetadata>, String?>((ref, clientId) async {
      final auth = ref.watch(authServiceProvider).value;
      return ref
          .watch(privateDocumentsServiceProvider)
          .listDocuments(clientId: clientId);
    });
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diff := rulekit.UnifiedDiff(tc.file, tc.src)
			if findings := rule.Check(diff); len(findings) != 0 {
				t.Fatalf("expected 0 findings for %s, got %d: %+v", tc.name, len(findings), findings)
			}
		})
	}
}

func TestWatchOutsideBuild_RiverpodInvalidContextsStillFlagged(t *testing.T) {
	rule := WatchOutsideBuildRule{}

	cases := []struct {
		name      string
		file      string
		src       string
		wantCount int
	}{
		{
			name: "ref.watch in ordinary non-provider class method",
			file: "lib/services/ordinary_service.dart",
			src: `class OrdinaryService {
  final Ref ref;
  OrdinaryService(this.ref);

  void load() {
    ref.watch(orgIdProvider);
  }
}
`,
			wantCount: 1,
		},
		{
			name: "ref.watch in unrelated method named create",
			file: "lib/services/unrelated_factory.dart",
			src: `class UnrelatedFactory {
  Service create(Ref ref) {
    ref.watch(orgIdProvider);
    return Service();
  }
}
`,
			wantCount: 1,
		},
		{
			name: "ref.watch in unrelated class extending custom base with create(Ref ref)",
			file: "lib/services/fake_provider.g.dart",
			src: `final class FakeProvider extends CustomBase {
  Service create(Ref ref) {
    ref.watch(orgIdProvider);
    return Service();
  }
}
`,
			wantCount: 1,
		},
		{
			name: "ref.watch in unannotated top-level function taking Ref",
			file: "lib/services/helper.dart",
			src: `Service buildService(Ref ref) {
  ref.watch(orgIdProvider);
  return Service();
}
`,
			wantCount: 1,
		},
		{
			name: "ref.watch in event callback inside @riverpod factory",
			file: "lib/features/appointments/data/callback_provider.dart",
			src: `@riverpod
WidgetFactory widgetFactory(Ref ref) {
  return WidgetFactory(
    onPressed: () {
      ref.watch(orgIdProvider);
    },
  );
}
`,
			wantCount: 1,
		},
		{
			name: "context.watch inside @riverpod factory is still flagged",
			file: "lib/features/appointments/data/context_provider.dart",
			src: `@riverpod
AppointmentService appointmentService(Ref ref) {
  final theme = context.watch<ThemeData>();
  return AppointmentService(theme);
}
`,
			wantCount: 1,
		},
		{
			name: "ref.watch in non-build method of @riverpod notifier class",
			file: "lib/features/clients/data/notifier_provider.dart",
			src: `@riverpod
class ClientSearchQuery extends _$ClientSearchQuery {
  @override
  String build() => '';

  void refresh() {
    ref.watch(orgIdProvider);
  }
}
`,
			wantCount: 1,
		},
		{
			name: "ref.watch in non-create method of generated $FunctionalProvider class",
			file: "lib/features/appointments/data/bad_generated.g.dart",
			src: `final class AppointmentServiceProvider
    extends $FunctionalProvider<AppointmentService, AppointmentService, AppointmentService>
    with $Provider<AppointmentService> {
  @override
  AppointmentService create(Ref ref) {
    ref.watch(orgIdProvider);
    return AppointmentService();
  }

  void helper(Ref ref) {
    ref.watch(orgIdProvider);
  }
}
`,
			wantCount: 1,
		},
		{
			name: "invalid function immediately after arrow @riverpod factory",
			file: "lib/features/org/after_arrow.dart",
			src: `@riverpod
OrgService orgService(Ref ref) => OrgService(ref.watch(orgIdProvider));

void badHelper(Ref ref) {
  ref.watch(orgIdProvider);
}
`,
			wantCount: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diff := rulekit.UnifiedDiff(tc.file, tc.src)
			findings := rule.Check(diff)
			if len(findings) != tc.wantCount {
				t.Fatalf("expected %d finding(s) for %s, got %d: %+v", tc.wantCount, tc.name, len(findings), findings)
			}
			for _, f := range findings {
				if f.Rule != "watch-outside-build" {
					t.Errorf("expected rule watch-outside-build, got %s", f.Rule)
				}
			}
		})
	}
}

func TestAsyncGapRule_KeepAliveRiverpodNotifier(t *testing.T) {
	rule := AsyncGapRule{}

	keepAlive := rulekit.UnifiedDiff("app/lib/features/auth/domain/auth_service.dart", `@Riverpod(keepAlive: true)
class AuthService extends _$AuthService {
  Future<void> _clearAccountScopedState() async {
    try {
      await ref.read(mediaCacheProvider).clearAll();
    } catch (_) {}
    try {
      await ref.read(idMapperProvider).clear();
    } catch (_) {}
  }
}
`)
	if got := rule.Check(keepAlive); len(got) != 0 {
		t.Fatalf("expected 0 findings for ref.read in @Riverpod(keepAlive: true) class, got %+v", got)
	}

	autoDispose := rulekit.UnifiedDiff("app/lib/features/auth/domain/temp_service.dart", `@riverpod
class TempService extends _$TempService {
  Future<void> clear() async {
    await ref.read(mediaCacheProvider).clearAll();
    await ref.read(idMapperProvider).clear();
  }
}
`)
	if got := rule.Check(autoDispose); len(got) == 0 {
		t.Fatal("expected unmounted-async-gap finding for auto-disposed @riverpod notifier")
	}
}
