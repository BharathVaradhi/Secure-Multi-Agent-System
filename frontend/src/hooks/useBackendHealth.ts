import { useQuery } from '@tanstack/react-query';
import { getHealth } from '@/services/api';

export function useBackendHealth() {
  return useQuery({
    queryKey: ['backend-health'],
    queryFn: ({ signal }) => getHealth(signal),
    refetchInterval: 30_000,
    retry: 1,
    staleTime: 10_000,
  });
}
